//! Opens the WebSocket to the signaling server: name lookup, TCP, TLS,
//! upgrade, each timed for the log (`docs/stage2-ice-recovery-design.md`
//! §13.5, §13.6).
//!
//! While a session waits for signaling, a second address is tried next to
//! the first. Whichever opens first is used and the other is dropped: only
//! one may go on to log in, since the server ends the older of two
//! connections with the same device key.

use std::fmt;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use rapport_protocol::MAX_MESSAGE_BYTES;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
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

/// One attempt under way.
struct Attempt {
    endpoint: usize,
    started: Instant,
    tracker: Tracker,
    opening: Pin<Box<dyn Future<Output = Result<Ws, String>> + Send>>,
}

impl Attempt {
    fn start(endpoints: &[Endpoint], endpoint: usize) -> Self {
        let tracker = Tracker::new();
        let (ep, t) = (endpoints[endpoint].clone(), tracker.clone());
        Self {
            endpoint,
            started: Instant::now(),
            tracker,
            opening: Box::pin(async move { open(&ep, &t).await }),
        }
    }
}

/// The attempt's result, never without one.
async fn result(slot: &mut Option<Attempt>) -> Result<Ws, String> {
    match slot {
        Some(a) => (&mut a.opening).await,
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
/// failed. Every attempt is logged here.
pub(super) async fn open_first(
    endpoints: &[Endpoint],
    first: usize,
    timing: &Timing,
    urgency: &Urgency,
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
                failed(&mut out, endpoints, &a, "connect timed out");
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
            Err(e) => failed(&mut out, endpoints, &a, &e),
        }
    }
}

fn failed(out: &mut Opening, endpoints: &[Endpoint], a: &Attempt, why: &str) {
    out.reached_server |= a.tracker.reached_server();
    tracing::info!(
        "signaling: {}: {why} ({})",
        endpoints[a.endpoint],
        a.tracker.lock().describe()
    );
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
    tcp.set_nodelay(true).map_err(|e| e.to_string())?;
    let stream = if ep.is_tls() {
        tracker.lock().enter(Stage::Tls);
        let name = ServerName::try_from(ep.host().to_owned()).map_err(|e| e.to_string())?;
        let tls = tokio_rustls::TlsConnector::from(tls_config()?)
            .connect(name, tcp)
            .await
            .map_err(|e| format!("TLS: {e}"))?;
        MaybeTlsStream::Rustls(tls)
    } else {
        MaybeTlsStream::Plain(tcp)
    };
    tracker.lock().enter(Stage::WebSocket);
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
}
