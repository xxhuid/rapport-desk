//! Opens the WebSocket to the signaling server: name lookup, TCP, TLS,
//! upgrade, each timed for the log (`docs/stage2-ice-recovery-design.md`
//! §13.5, §13.6).
//!
//! While a session waits for signaling, a second address is tried next to
//! the first. Whichever opens first is used and the other is dropped: only
//! one may go on to log in, since the server ends the older of two
//! connections with the same device key.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use rapport_protocol::MAX_MESSAGE_BYTES;
use rapport_session::log_limit::{LeftOut, LogLimit};
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use super::client::{SUBPROTOCOL, Timing};
use super::urgency::Urgency;
use super::url::Endpoint;

pub(super) type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// The steps of one attempt, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stage {
    Dns,
    Tcp,
    Tls,
    WebSocket,
}

impl fmt::Display for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Dns => "DNS",
            Self::Tcp => "TCP",
            Self::Tls => "TLS",
            Self::WebSocket => "WebSocket",
        })
    }
}

/// How far an attempt got and how long each step took.
#[derive(Debug, Clone)]
struct Progress {
    stage: Stage,
    since: Instant,
    done: Vec<(Stage, Duration)>,
}

impl Progress {
    fn new() -> Self {
        Self {
            stage: Stage::Dns,
            since: Instant::now(),
            done: Vec::new(),
        }
    }

    fn enter(&mut self, next: Stage) {
        self.finish();
        self.stage = next;
    }

    fn finish(&mut self) {
        let now = Instant::now();
        self.done
            .push((self.stage, now.saturating_duration_since(self.since)));
        self.since = now;
    }

    /// `DNS 3 ms, TCP 151 ms, TLS unfinished after 3846 ms`: never an
    /// address.
    fn describe(&self) -> String {
        let mut parts: Vec<String> = self
            .done
            .iter()
            .map(|(s, d)| format!("{s} {} ms", d.as_millis()))
            .collect();
        if self.done.last().is_none_or(|(s, _)| *s != self.stage) {
            parts.push(format!(
                "{} unfinished after {} ms",
                self.stage,
                self.since.elapsed().as_millis()
            ));
        }
        parts.join(", ")
    }
}

#[derive(Debug, Clone)]
struct Tracker(Arc<Mutex<Progress>>);

impl Tracker {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Progress::new())))
    }

    fn lock(&self) -> MutexGuard<'_, Progress> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The server's side answered at all: the attempt counts there.
    fn reached_server(&self) -> bool {
        self.lock().stage > Stage::Tcp
    }
}

/// One attempt under way, in a task of its own: checking a certificate may
/// block for seconds on Windows, and must not hold up the other attempt.
/// Dropping it gives it up.
struct Attempt {
    endpoint: usize,
    started: Instant,
    tracker: Tracker,
    opening: JoinHandle<Result<Ws, String>>,
}

impl Drop for Attempt {
    fn drop(&mut self) {
        self.opening.abort();
    }
}

impl Attempt {
    fn start(endpoints: &[Endpoint], endpoint: usize) -> Self {
        let tracker = Tracker::new();
        let (ep, t) = (endpoints[endpoint].clone(), tracker.clone());
        Self {
            endpoint,
            started: Instant::now(),
            tracker,
            opening: tokio::spawn(async move { open(&ep, &t).await }),
        }
    }
}

/// The attempt's result, never without one.
async fn result(slot: &mut Option<Attempt>) -> Result<Ws, String> {
    match slot {
        Some(a) => (&mut a.opening)
            .await
            .unwrap_or_else(|_| Err("the attempt was cancelled".into())),
        None => std::future::pending().await,
    }
}

/// What came out of trying to open a connection.
pub(super) struct Opening {
    /// The open connection, if any.
    pub ws: Option<Ws>,
    /// Its address, or the last one tried.
    pub endpoint: usize,
    pub started: Instant,
    /// A server was reached: it counts new connections, so the next try
    /// must not follow too soon.
    pub reached_server: bool,
}

/// Opens a connection to `endpoints[first]`; while it is urgent, also to
/// the address after it once the first took [`Timing::second_after`] or
/// failed. Every attempt is logged here; `repeated` holds back the same
/// failure while it is urgent (`docs/stage2-congestion-design.md` §6).
pub(super) async fn open_first(
    endpoints: &[Endpoint],
    first: usize,
    timing: &Timing,
    urgency: &Urgency,
    repeated: &mut LogLimit,
) -> Opening {
    let started = Instant::now();
    let mut out = Opening {
        ws: None,
        endpoint: first,
        started,
        reached_server: false,
    };
    let mut slots = [Some(Attempt::start(endpoints, first)), None];
    let mut second = (endpoints.len() > 1).then(|| (first + 1) % endpoints.len());
    loop {
        let urgent = urgency.is_urgent();
        let limit = if urgent {
            timing.urgent_connect
        } else {
            timing.connect
        };
        for slot in &mut slots {
            if let Some(a) = slot.take_if(|a| a.started.elapsed() >= limit) {
                failed(
                    &mut out,
                    endpoints,
                    &a,
                    "connect timed out",
                    urgent.then_some(&mut *repeated),
                );
            }
        }
        let mut wake = started + timing.second_after;
        if urgent
            && let Some(i) = second
            && (slots[0].is_none() || Instant::now() >= wake)
        {
            second = None;
            out.endpoint = i;
            slots[1] = Some(Attempt::start(endpoints, i));
        }
        let Some(deadline) = slots.iter().flatten().map(|a| a.started + limit).min() else {
            return out;
        };
        if !urgent || second.is_none() {
            wake = deadline;
        }
        let [a, b] = &mut slots;
        let (n, r) = tokio::select! {
            r = result(a) => (0, r),
            r = result(b) => (1, r),
            () = tokio::time::sleep_until(wake.min(deadline)) => continue,
            () = urgency.changed() => continue,
        };
        let Some(a) = slots[n].take() else { continue };
        match r {
            Ok(ws) => {
                a.tracker.lock().finish();
                // agent-log-stats.ps1 counts the failures.
                for (line, more) in repeated.flush() {
                    tracing::info!("signaling: {line}{more}");
                }
                tracing::info!(
                    "signaling: connected to {} ({})",
                    endpoints[a.endpoint],
                    a.tracker.lock().describe()
                );
                for other in slots.iter().flatten() {
                    tracing::info!(
                        "signaling: {} not needed any more ({})",
                        endpoints[other.endpoint],
                        other.tracker.lock().describe()
                    );
                }
                out.reached_server = true;
                out.endpoint = a.endpoint;
                out.ws = Some(ws);
                return out;
            }
            Err(e) => {
                let repeated = urgent.then_some(&mut *repeated);
                failed(&mut out, endpoints, &a, &e, repeated);
            }
        }
    }
}

fn failed(
    out: &mut Opening,
    endpoints: &[Endpoint],
    a: &Attempt,
    why: &str,
    repeated: Option<&mut LogLimit>,
) {
    out.reached_server |= a.tracker.reached_server();
    // The times of the steps differ every time: not part of what repeats.
    let line = format!("{}: {why}", endpoints[a.endpoint]);
    let more = match repeated {
        Some(r) => match r.check(std::time::Instant::now(), &line) {
            Some(more) => more,
            None => return,
        },
        None => LeftOut(0),
    };
    tracing::info!("signaling: {line} ({}){more}", a.tracker.lock().describe());
}

fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    static CONFIG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            use rustls_platform_verifier::BuilderVerifierExt;
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .and_then(|b| b.with_platform_verifier())
                .map(|b| Arc::new(b.with_no_client_auth()))
                .map_err(|e| format!("TLS setup: {e}"))
        })
        .clone()
}

/// The certificate must be valid for `host`, the name in the address.
async fn tls_connect(
    host: &str,
    tcp: TcpStream,
    config: Arc<rustls::ClientConfig>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let name = ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
    tokio_rustls::TlsConnector::from(config)
        .connect(name, tcp)
        .await
        .map_err(|e| format!("TLS: {e}"))
}

async fn open(ep: &Endpoint, tracker: &Tracker) -> Result<Ws, String> {
    let mut req = ep
        .as_str()
        .into_client_request()
        .map_err(|e| e.to_string())?;
    req.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(SUBPROTOCOL),
    );
    let ws_cfg = WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_MESSAGE_BYTES));
    // Looked up anew every time: another network may know another address.
    let addrs: Vec<_> = tokio::net::lookup_host((ep.host(), ep.port()))
        .await
        .map_err(|e| format!("name lookup: {e}"))?
        .collect();
    tracker.lock().enter(Stage::Tcp);
    let tcp = TcpStream::connect(&addrs[..])
        .await
        .map_err(|e| e.to_string())?;
    // From here on the server counts the connection.
    tracker.lock().enter(if ep.is_tls() {
        Stage::Tls
    } else {
        Stage::WebSocket
    });
    tcp.set_nodelay(true).map_err(|e| e.to_string())?;
    let stream = if ep.is_tls() {
        let tls = tls_connect(ep.host(), tcp, tls_config()?).await?;
        tracker.lock().enter(Stage::WebSocket);
        MaybeTlsStream::Rustls(tls)
    } else {
        MaybeTlsStream::Plain(tcp)
    };
    let (ws, resp) = tokio_tungstenite::client_async_with_config(req, stream, Some(ws_cfg))
        .await
        .map_err(|e| e.to_string())?;
    let agreed = resp
        .headers()
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok());
    if agreed != Some(SUBPROTOCOL) {
        return Err("server did not accept the rapport.v1 subprotocol".into());
    }
    Ok(ws)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn progress_names_each_step_and_the_unfinished_one() {
        let ms = Duration::from_millis;
        let mut p = Progress::new();
        tokio::time::advance(ms(3)).await;
        p.enter(Stage::Tcp);
        tokio::time::advance(ms(150)).await;
        p.enter(Stage::Tls);
        tokio::time::advance(ms(3847)).await;
        assert_eq!(
            p.describe(),
            "DNS 3 ms, TCP 150 ms, TLS unfinished after 3847 ms"
        );
        p.enter(Stage::WebSocket);
        tokio::time::advance(ms(20)).await;
        p.finish();
        assert_eq!(
            p.describe(),
            "DNS 3 ms, TCP 150 ms, TLS 3847 ms, WebSocket 20 ms"
        );
    }

    /// A TLS server with a certificate of its own for `signal.test` and
    /// `127.0.0.1`, and a client configuration that trusts only it.
    async fn tls_server() -> (std::net::SocketAddr, Arc<rustls::ClientConfig>) {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let names = vec!["signal.test".into(), "127.0.0.1".into()];
        let cert = rcgen::generate_simple_self_signed(names).unwrap();
        let der = cert.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(der.clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                // The client sees the certificate; nothing more is needed.
                let _ = acceptor.accept(tcp).await;
            }
        });
        (addr, Arc::new(client))
    }

    #[tokio::test]
    async fn the_certificate_must_name_the_host_of_the_address() {
        let (addr, client) = tls_server().await;
        for (host, ok) in [
            ("signal.test", true),
            ("other.test", false),
            ("127.0.0.1", true),
            ("127.0.0.2", false),
        ] {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let r = tls_connect(host, tcp, client.clone()).await;
            assert_eq!(r.is_ok(), ok, "{host}: {:?}", r.err());
        }
    }

    /// Its name is right (see above): only the trust is missing.
    #[tokio::test]
    async fn a_certificate_the_system_does_not_trust_is_refused() {
        let (addr, _) = tls_server().await;
        let ep = crate::signal::url::parse(&format!("wss://{addr}/v1/ws")).unwrap();
        let tracker = Tracker::new();
        let e = open(&ep, &tracker).await.err().unwrap();
        assert!(e.starts_with("TLS: "), "{e}");
        // The upgrade request was never sent.
        assert_eq!(tracker.lock().stage, Stage::Tls);
    }
}
