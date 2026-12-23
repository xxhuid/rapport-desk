//! Local TURN bridge (`docs/stage2-ice-recovery-design.md` §3.2, §3.3).
//!
//! webrtc-rs 0.21 reaches TURN servers over UDP only: it skips `turns:`
//! and `?transport=tcp` URLs. For each such URL a bridge listens on a
//! loopback UDP port, and the library is given `turn:127.0.0.1:<port>`
//! instead. Every datagram the library sends there is one STUN message or
//! one ChannelData message; the bridge writes it unchanged onto a TCP (or
//! TLS) connection to the real server, and splits what comes back by the
//! length in each message header (RFC 8656 §12.5: ChannelData is padded to
//! a multiple of 4 bytes on streams). TURN authentication covers the
//! message bytes, which are never altered, so the server sees ordinary
//! TURN over TCP/TLS. The bridge never parses TURN beyond the headers and
//! never logs message contents or credentials.

use bytes::{Buf, BytesMut};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};

/// How the library reaches a TURN server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RelayTransport {
    Udp,
    Tcp,
    Tls,
}

/// Messages queued for one connection (also while it is being set up);
/// more are dropped, as UDP would.
const QUEUE: usize = 32;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// A server that stops reading ends its connection after this long.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// After a connection ends, the next datagram from the same sender opens a
/// new one at most this often.
pub(crate) const RECONNECT_INTERVAL: Duration = Duration::from_secs(5);
/// Connections one sender may open (one per TURN allocation; reconnects
/// included).
const MAX_CONNECTIONS: u32 = 10;
/// Connections one bridge opens within [`DIAL_WINDOW`], all senders
/// together (design §12.2): the 12 ICE restarts an agent accepts in that
/// time, and some reconnects.
const MAX_DIALS: usize = 20;
const DIAL_WINDOW: Duration = Duration::from_secs(60);
/// Local senders one bridge serves at a time, each on its own connection:
/// TURN over TCP ties an allocation to its connection (RFC 6062 §2), so
/// senders never share one. Each ICE restart brings a new sender, which
/// takes the place of one that fell silent (see [`SENDER_IDLE`]).
const MAX_SENDERS: usize = 4;
/// A sender keeps its place until it has sent nothing for this long, so
/// that another program on this computer cannot push out a relay in use
/// (one carries a packet at least every second).
pub(crate) const SENDER_IDLE: Duration = Duration::from_secs(10);
const STUN_HEADER: usize = 20;
const CHANNEL_HEADER: usize = 4;
/// Largest message either kind can describe in its 16-bit length.
const MAX_MESSAGE: usize = STUN_HEADER + u16::MAX as usize;
const DEFAULT_TURN_PORT: u16 = 3478;
const DEFAULT_TURNS_PORT: u16 = 5349;
const MAX_HOST_LEN: usize = 253;

/// A `turn:` / `turns:` URL the bridge can serve.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct TurnUrl {
    pub transport: RelayTransport,
    pub host: String,
    pub port: u16,
}

/// Reads a `turn:` or `turns:` URL (RFC 7065). `None` for anything else
/// (`stun:`, DTLS `turns:...?transport=udp`, malformed), which is passed to
/// the library unchanged.
pub(crate) fn parse_turn_url(url: &str) -> Option<TurnUrl> {
    let (scheme, rest) = url.split_once(':')?;
    let secure = match scheme.to_ascii_lowercase().as_str() {
        "turn" => false,
        "turns" => true,
        _ => return None,
    };
    let (hostport, query) = match rest.split_once('?') {
        Some((h, q)) => (h, Some(q)),
        None => (rest, None),
    };
    let proto = match query {
        None => None,
        Some(q) => {
            let value = q.strip_prefix("transport=")?;
            Some(value.to_ascii_lowercase())
        }
    };
    let transport = match (secure, proto.as_deref()) {
        (false, None | Some("udp")) => RelayTransport::Udp,
        (false, Some("tcp")) => RelayTransport::Tcp,
        (true, None | Some("tcp")) => RelayTransport::Tls,
        _ => return None,
    };
    let default_port = if secure {
        DEFAULT_TURNS_PORT
    } else {
        DEFAULT_TURN_PORT
    };
    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let (host, after) = v6.split_once(']')?;
        let port = match after {
            "" => default_port,
            p => p.strip_prefix(':')?.parse().ok()?,
        };
        if host.is_empty() || !host.chars().all(|c| c.is_ascii_hexdigit() || c == ':') {
            return None;
        }
        (host.to_owned(), port)
    } else {
        let (host, port) = match hostport.split_once(':') {
            Some((h, p)) => (h, p.parse().ok()?),
            None => (hostport, default_port),
        };
        let valid = !host.is_empty()
            && host.len() <= MAX_HOST_LEN
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
        if !valid {
            return None;
        }
        (host.to_ascii_lowercase(), port)
    };
    if port == 0 {
        return None;
    }
    Some(TurnUrl {
        transport,
        host,
        port,
    })
}

const fn padded(n: usize) -> usize {
    (n + 3) & !3
}

/// A datagram from the library as it goes onto the stream; `None` if it is
/// neither a STUN message nor ChannelData of consistent length.
pub(crate) fn outgoing_frame(d: &[u8]) -> Option<Vec<u8>> {
    if d.len() < CHANNEL_HEADER {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([d[2], d[3]]));
    match d[0] >> 6 {
        0 => (len % 4 == 0 && d.len() == STUN_HEADER + len).then(|| d.to_vec()),
        1 => {
            let msg = CHANNEL_HEADER + len;
            // Over UDP the padding is optional.
            if d.len() < msg || d.len() > padded(msg) {
                return None;
            }
            let mut v = d[..msg].to_vec();
            v.resize(padded(msg), 0);
            Some(v)
        }
        _ => None,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BadFrame;

/// Takes the next complete message off the stream buffer, without the
/// stream padding. `Ok(None)`: more bytes are needed.
pub(crate) fn next_frame(buf: &mut BytesMut) -> Result<Option<Vec<u8>>, BadFrame> {
    if buf.len() < CHANNEL_HEADER {
        return Ok(None);
    }
    let len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    let (msg, wire) = match buf[0] >> 6 {
        0 if len % 4 == 0 => (STUN_HEADER + len, STUN_HEADER + len),
        1 => (CHANNEL_HEADER + len, padded(CHANNEL_HEADER + len)),
        _ => return Err(BadFrame),
    };
    if buf.len() < wire {
        return Ok(None);
    }
    let frame = buf[..msg].to_vec();
    buf.advance(wire);
    Ok(Some(frame))
}

/// Where a bridge connects, and how.
#[derive(Clone)]
pub(crate) struct Dial {
    pub host: String,
    pub port: u16,
    /// `Some` for TLS.
    pub tls: Option<Arc<rustls::ClientConfig>>,
    pub reconnect_interval: Duration,
    pub sender_idle: Duration,
    /// Tests only: allow a server on this computer.
    pub allow_loopback: bool,
}

/// Addresses a TURN server may not have: the URL comes from the signaling
/// server, which must not be able to point this computer's connections at
/// itself or at link-local services (`docs/security.md` 2.2).
fn dialable(ip: IpAddr, allow_loopback: bool) -> bool {
    let ip = ip.to_canonical();
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    if ip.is_loopback() {
        return allow_loopback;
    }
    match ip {
        IpAddr::V4(v4) => !(v4.is_link_local() || v4.is_broadcast()),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) != 0xfe80,
    }
}

/// TLS settings for `turns:`: the operating system's trust store, as the
/// signaling client uses (design §3.3, decision 6). No way to skip checks.
pub(crate) fn platform_tls() -> Option<Arc<rustls::ClientConfig>> {
    static CONFIG: OnceLock<Option<Arc<rustls::ClientConfig>>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            use rustls_platform_verifier::BuilderVerifierExt;
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            match rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .and_then(|b| b.with_platform_verifier())
            {
                Ok(b) => Some(Arc::new(b.with_no_client_auth())),
                Err(e) => {
                    tracing::warn!("TURN over TLS unavailable: {e}");
                    None
                }
            }
        })
        .clone()
}

/// A running bridge; stops when dropped.
pub(crate) struct TurnBridge {
    local: SocketAddr,
    task: JoinHandle<()>,
}

impl TurnBridge {
    pub(crate) async fn start(dial: Dial) -> io::Result<Self> {
        let sock = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?);
        let local = sock.local_addr()?;
        tracing::debug!(
            "TURN bridge {local} -> {}:{} ({})",
            dial.host,
            dial.port,
            if dial.tls.is_some() { "tls" } else { "tcp" }
        );
        let task = tokio::spawn(run(sock, dial));
        Ok(Self { local, task })
    }

    pub(crate) fn port(&self) -> u16 {
        self.local.port()
    }

    /// The URL handed to the library in place of the real one.
    pub(crate) fn url(&self) -> String {
        format!("turn:127.0.0.1:{}?transport=udp", self.local.port())
    }
}

impl Drop for TurnBridge {
    fn drop(&mut self) {
        // Ends the connections too: `run` owns their tasks.
        self.task.abort();
    }
}

/// One local sender's connection.
struct Sender {
    conn: Option<mpsc::Sender<Vec<u8>>>,
    last_dial: Option<Instant>,
    dials: u32,
    last_seen: Instant,
}

/// Makes room for a new sender: the one silent the longest goes, and its
/// connection with it, if it has been silent for `idle`.
fn make_room(senders: &mut HashMap<SocketAddr, Sender>, idle: Duration, now: Instant) -> bool {
    if senders.len() < MAX_SENDERS {
        return true;
    }
    let oldest = senders
        .iter()
        .min_by_key(|(_, s)| s.last_seen)
        .filter(|(_, s)| now.saturating_duration_since(s.last_seen) >= idle)
        .map(|(a, _)| *a);
    // Dropping the sender ends its connection task.
    oldest.is_some_and(|a| senders.remove(&a).is_some())
}

/// At most [`MAX_DIALS`] connections in any [`DIAL_WINDOW`].
#[derive(Default)]
struct DialGate(VecDeque<Instant>);

impl DialGate {
    fn allow(&mut self, now: Instant) -> bool {
        while self
            .0
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= DIAL_WINDOW)
        {
            self.0.pop_front();
        }
        if self.0.len() >= MAX_DIALS {
            return false;
        }
        self.0.push_back(now);
        true
    }
}

async fn run(sock: Arc<UdpSocket>, dial: Dial) {
    let mut senders: HashMap<SocketAddr, Sender> = HashMap::new();
    let mut gate = DialGate::default();
    let mut warned_full = false;
    // Owned here, so stopping the bridge stops every connection.
    let mut tasks = JoinSet::new();
    let mut buf = vec![0u8; MAX_MESSAGE + 4];
    loop {
        while tasks.try_join_next().is_some() {}
        let (n, from) = match sock.recv_from(&mut buf).await {
            Ok(r) => r,
            // Windows reports an earlier send to a closed port this way.
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
            Err(e) => {
                tracing::warn!("TURN bridge stopped: {e}");
                return;
            }
        };
        // Only programs on this computer (design §3.3).
        if !from.ip().is_loopback() {
            continue;
        }
        let Some(frame) = outgoing_frame(&buf[..n]) else {
            continue;
        };
        let now = Instant::now();
        if !senders.contains_key(&from) {
            if !make_room(&mut senders, dial.sender_idle, now) {
                if !warned_full {
                    warned_full = true;
                    tracing::warn!("TURN bridge: ignoring further local senders");
                }
                continue;
            }
            senders.insert(
                from,
                Sender {
                    conn: None,
                    last_dial: None,
                    dials: 0,
                    last_seen: now,
                },
            );
        }
        let Some(s) = senders.get_mut(&from) else {
            continue;
        };
        s.last_seen = now;
        if s.conn.as_ref().is_some_and(mpsc::Sender::is_closed) {
            s.conn = None;
        }
        if s.conn.is_none() {
            let allowed = s.dials < MAX_CONNECTIONS
                && s.last_dial
                    .is_none_or(|t| t.elapsed() >= dial.reconnect_interval)
                && gate.allow(now);
            if !allowed {
                continue;
            }
            s.dials += 1;
            s.last_dial = Some(now);
            let (tx, rx) = mpsc::channel(QUEUE);
            tasks.spawn(connection(dial.clone(), rx, sock.clone(), from));
            s.conn = Some(tx);
        }
        if let Some(c) = &s.conn {
            // Full: dropped, as on a congested UDP path.
            let _ = c.try_send(frame);
        }
    }
}

/// The server's address, refusing those `dialable` rules out.
async fn resolve(dial: &Dial) -> Option<SocketAddr> {
    let target = (dial.host.as_str(), dial.port);
    let addrs = match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host(target)).await {
        Ok(Ok(a)) => a.collect::<Vec<_>>(),
        Ok(Err(e)) => {
            tracing::warn!("TURN bridge: cannot resolve {}: {e}", dial.host);
            return None;
        }
        Err(_) => {
            tracing::warn!("TURN bridge: resolving {} timed out", dial.host);
            return None;
        }
    };
    let found = addrs
        .iter()
        .copied()
        .find(|a| dialable(a.ip(), dial.allow_loopback));
    if found.is_none() && !addrs.is_empty() {
        tracing::warn!("TURN bridge: {} has no address a relay may have", dial.host);
    }
    found
}

async fn connection(
    dial: Dial,
    rx: mpsc::Receiver<Vec<u8>>,
    sock: Arc<UdpSocket>,
    owner: SocketAddr,
) {
    let target = format!("{}:{}", dial.host, dial.port);
    let Some(addr) = resolve(&dial).await else {
        return;
    };
    let tcp = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            tracing::warn!("TURN bridge: cannot reach {target}: {e}");
            return;
        }
        Err(_) => {
            tracing::warn!("TURN bridge: {target} timed out");
            return;
        }
    };
    let _ = tcp.set_nodelay(true);
    match dial.tls {
        None => {
            tracing::debug!("TURN bridge: connected to {target} (tcp)");
            pump(tcp, rx, &sock, owner).await;
        }
        Some(cfg) => {
            // The name in the URL, not the address: the certificate is
            // checked against what the signaling server named.
            let Ok(name) = rustls::pki_types::ServerName::try_from(dial.host.clone()) else {
                tracing::warn!("TURN bridge: {} is not a TLS server name", dial.host);
                return;
            };
            let connector = tokio_rustls::TlsConnector::from(cfg);
            let tls =
                match tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(name, tcp)).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        tracing::warn!("TURN bridge: TLS with {target} failed: {e}");
                        return;
                    }
                    Err(_) => {
                        tracing::warn!("TURN bridge: TLS with {target} timed out");
                        return;
                    }
                };
            tracing::debug!("TURN bridge: connected to {target} (tls)");
            pump(tls, rx, &sock, owner).await;
        }
    }
    tracing::debug!("TURN bridge: connection to {target} closed");
}

/// Moves messages both ways until either side ends.
async fn pump<S: AsyncRead + AsyncWrite>(
    stream: S,
    mut rx: mpsc::Receiver<Vec<u8>>,
    sock: &UdpSocket,
    owner: SocketAddr,
) {
    let (mut r, mut w) = tokio::io::split(stream);
    let mut inbuf = BytesMut::with_capacity(8192);
    loop {
        tokio::select! {
            m = rx.recv() => match m {
                None => return,
                Some(frame) => {
                    let write = tokio::time::timeout(WRITE_TIMEOUT, w.write_all(&frame));
                    if !matches!(write.await, Ok(Ok(()))) {
                        return;
                    }
                }
            },
            read = async {
                inbuf.reserve(8192);
                r.read_buf(&mut inbuf).await
            } => match read {
                Ok(0) | Err(_) => return,
                Ok(_) => loop {
                    match next_frame(&mut inbuf) {
                        Ok(Some(f)) => {
                            let _ = sock.send_to(&f, owner).await;
                        }
                        Ok(None) => break,
                        Err(BadFrame) => {
                            tracing::warn!("TURN bridge: malformed data from the server");
                            return;
                        }
                    }
                },
            },
        }
    }
}

#[cfg(test)]
mod tests;
