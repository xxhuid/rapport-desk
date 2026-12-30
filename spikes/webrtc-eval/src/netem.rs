//! In-process network emulator: a UDP relay between peer A and peer B that
//! adds one-way delay, jitter, random loss and a bandwidth cap with a
//! bounded queue (tail drop), independently per direction.
//!
//! A is told B lives at `to_b` and B is told A lives at `to_a`:
//!   A --> to_b socket --(impair)--> sent from to_a socket --> B
//!   B --> to_a socket --(impair)--> sent from to_b socket --> A
//! so each side always sees the other at a single, stable address.

use rand::Rng;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio::time::Instant;

#[derive(Debug, Clone, Copy)]
pub struct Impairment {
    pub one_way_delay: Duration,
    pub jitter: Duration,
    pub loss: f64,
    /// Bottleneck rate in bits per second; `None` = unlimited.
    pub rate_bps: Option<u64>,
    /// Maximum queueing delay at the bottleneck before tail drop.
    pub queue_limit: Duration,
}

impl Impairment {
    pub const NONE: Impairment = Impairment {
        one_way_delay: Duration::ZERO,
        jitter: Duration::ZERO,
        loss: 0.0,
        rate_bps: None,
        queue_limit: Duration::from_millis(300),
    };
}

#[derive(Debug, Default)]
pub struct DirStats {
    pub packets: AtomicU64,
    pub bytes: AtomicU64,
    pub dropped_random: AtomicU64,
    pub dropped_queue: AtomicU64,
}

pub struct Netem {
    pub to_a: SocketAddr,
    pub to_b: SocketAddr,
    pub a_to_b: Arc<DirStats>,
    pub b_to_a: Arc<DirStats>,
    peers: Arc<Mutex<(Option<SocketAddr>, Option<SocketAddr>)>>,
    imp: SharedImp,
}

/// The impairment in force; may change while packets flow.
type SharedImp = Arc<std::sync::Mutex<Impairment>>;

impl Netem {
    pub async fn start(imp: Impairment) -> anyhow::Result<Netem> {
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await?); // faces A, impersonates B
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await?); // faces B, impersonates A
        let peers = Arc::new(Mutex::new((None, None)));
        let a_to_b = Arc::new(DirStats::default());
        let b_to_a = Arc::new(DirStats::default());
        let imp = Arc::new(std::sync::Mutex::new(imp));
        let n = Netem {
            to_b: sock_a.local_addr()?,
            to_a: sock_b.local_addr()?,
            a_to_b: a_to_b.clone(),
            b_to_a: b_to_a.clone(),
            peers: peers.clone(),
            imp: imp.clone(),
        };
        // A sends into sock_a; forward out of sock_b to B.
        tokio::spawn(pump(sock_a.clone(), sock_b.clone(), peers.clone(), true, imp.clone(), a_to_b));
        tokio::spawn(pump(sock_b, sock_a, peers, false, imp, b_to_a));
        Ok(n)
    }

    /// The path changes, e.g. from Wi-Fi to a phone hotspot.
    pub fn set_impairment(&self, imp: Impairment) {
        *self.imp.lock().unwrap() = imp;
    }

    /// Real addresses of the peers, known once they have bound their sockets.
    pub async fn set_peers(&self, a: SocketAddr, b: SocketAddr) {
        *self.peers.lock().await = (Some(a), Some(b));
    }
}

async fn pump(
    rx: Arc<UdpSocket>,
    tx: Arc<UdpSocket>,
    peers: Arc<Mutex<(Option<SocketAddr>, Option<SocketAddr>)>>,
    a_to_b: bool,
    shared: SharedImp,
    stats: Arc<DirStats>,
) {
    let mut buf = vec![0u8; 2048];
    // Time at which the bottleneck link becomes free.
    let mut link_free = Instant::now();
    loop {
        let Ok((n, _from)) = rx.recv_from(&mut buf).await else {
            return;
        };
        let dest = {
            let p = peers.lock().await;
            if a_to_b { p.1 } else { p.0 }
        };
        let Some(dest) = dest else { continue };
        stats.packets.fetch_add(1, Ordering::Relaxed);
        stats.bytes.fetch_add(n as u64, Ordering::Relaxed);

        let imp = *shared.lock().unwrap();
        let mut rng = rand::rng();
        if imp.loss > 0.0 && rng.random::<f64>() < imp.loss {
            stats.dropped_random.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let now = Instant::now();
        let departure = if let Some(rate) = imp.rate_bps {
            let start = link_free.max(now);
            if start - now > imp.queue_limit {
                stats.dropped_queue.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let tx_time = Duration::from_secs_f64((n as f64 * 8.0) / rate as f64);
            link_free = start + tx_time;
            link_free
        } else {
            now
        };
        let jitter = if imp.jitter.is_zero() {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(rng.random::<f64>() * imp.jitter.as_secs_f64())
        };
        let deliver_at = departure + imp.one_way_delay + jitter;
        let data = buf[..n].to_vec();
        let tx = tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep_until(deliver_at).await;
            let _ = tx.send_to(&data, dest).await;
        });
    }
}

/// Rewrites the host candidate `real` in an SDP to `fake` so the other peer
/// sends through the emulator, and drops every other candidate.
pub fn rewrite_sdp(sdp: &str, real: SocketAddr, fake: SocketAddr) -> String {
    let needle = format!("{} {} typ host", real.ip(), real.port());
    let replacement = format!("{} {} typ host", fake.ip(), fake.port());
    let mut out = String::with_capacity(sdp.len());
    for line in sdp.split_inclusive('\n') {
        if line.starts_with("a=candidate:") {
            if line.contains(&needle) {
                out.push_str(&line.replace(&needle, &replacement));
            }
            continue;
        }
        out.push_str(line);
    }
    out
}

/// Finds the first IPv4 UDP host candidate in an SDP.
pub fn first_host_candidate(sdp: &str) -> Option<SocketAddr> {
    sdp.lines()
        .filter(|l| l.starts_with("a=candidate:"))
        .find_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            // a=candidate:<f> <comp> <proto> <prio> <ip> <port> typ host
            if f.len() >= 8 && f[2].eq_ignore_ascii_case("udp") && f[7] == "host" {
                format!("{}:{}", f[4], f[5]).parse().ok().filter(|a: &SocketAddr| a.is_ipv4())
            } else {
                None
            }
        })
}
