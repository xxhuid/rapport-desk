//! A UDP path between two peers on this computer that can be cut.

// Helpers outside `#[test]` functions panic on failure too: a test module.
#![allow(clippy::unwrap_used)]

use rapport_transport::IceCandidate;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::net::UdpSocket;
use tokio::task::AbortHandle;

/// Every packet takes this long while the path is lossy.
const LOSSY_DELAY: std::time::Duration = std::time::Duration::from_millis(40);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn random() -> u64 {
    // Seeded anew each time; good enough to drop packets.
    RandomState::new().build_hasher().finish()
}

/// Which end a packet is on its way to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum To {
    Controller,
    Agent,
}

#[derive(Default)]
struct Cut {
    controller: AtomicBool,
    agent: AtomicBool,
    /// Loses this many of 1000 packets at random, both ways.
    loss: AtomicU64,
    /// Loses everything but STUN, both ways.
    only_stun: AtomicBool,
}

/// A path between two peers on this computer: each learns only addresses
/// of the path's own sockets, so every packet crosses it and can be lost.
#[derive(Default)]
pub struct Path {
    cut: Arc<Cut>,
    /// The real address of a candidate → the socket standing in for it.
    ends: Arc<Mutex<HashMap<SocketAddr, Arc<UdpSocket>>>>,
    tasks: Mutex<Vec<AbortHandle>>,
}

impl Drop for Path {
    fn drop(&mut self) {
        for t in lock(&self.tasks).iter() {
            t.abort();
        }
    }
}

impl Path {
    /// Loses every packet to `end` from now on, or none.
    pub fn cut(&self, end: To, cut: bool) {
        match end {
            To::Controller => self.cut.controller.store(cut, Ordering::SeqCst),
            To::Agent => self.cut.agent.store(cut, Ordering::SeqCst),
        }
    }

    /// Loses `permille` of the packets at random from now on and delays the
    /// rest a little; the path itself stays up.
    // Not every test file that uses this module needs it.
    #[allow(dead_code)]
    pub fn lose(&self, permille: u64) {
        self.cut.loss.store(permille, Ordering::SeqCst);
    }

    /// From now on only STUN gets through: ICE's checks, but no data.
    #[allow(dead_code)]
    pub fn only_stun(&self) {
        self.cut.only_stun.store(true, Ordering::SeqCst);
    }

    /// `c`, a candidate of `owner`, as the other side is to see it.
    pub async fn through(&self, owner: To, mut c: IceCandidate) -> IceCandidate {
        // candidate:<foundation> <component> <transport> <priority> <ip> <port> ...
        let mut f: Vec<String> = c.candidate.split(' ').map(str::to_owned).collect();
        let real: SocketAddr = format!("{}:{}", f[4], f[5]).parse().unwrap();
        let known = lock(&self.ends).get(&real).cloned();
        let sock = match known {
            Some(s) => s,
            None => {
                let s = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                lock(&self.ends).insert(real, s.clone());
                let (ends, cut, sock) = (self.ends.clone(), self.cut.clone(), s.clone());
                let task = tokio::spawn(async move {
                    let mut buf = vec![0u8; 65_536];
                    loop {
                        let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                            continue;
                        };
                        let lost = match owner {
                            To::Controller => &cut.controller,
                            To::Agent => &cut.agent,
                        };
                        let loss = cut.loss.load(Ordering::SeqCst);
                        // STUN's magic cookie (RFC 8489).
                        let stun = buf[..n].get(4..8) == Some(&[0x21, 0x12, 0xA4, 0x42]);
                        if lost.load(Ordering::SeqCst)
                            || (cut.only_stun.load(Ordering::SeqCst) && !stun)
                            || random() % 1000 < loss
                        {
                            continue;
                        }
                        // It arrives from the address the receiver knows.
                        let as_known = lock(&ends).get(&from).cloned();
                        let Some(s) = as_known else { continue };
                        if loss == 0 {
                            let _ = s.send_to(&buf[..n], real).await;
                        } else {
                            let data = buf[..n].to_vec();
                            tokio::spawn(async move {
                                tokio::time::sleep(LOSSY_DELAY).await;
                                let _ = s.send_to(&data, real).await;
                            });
                        }
                    }
                });
                lock(&self.tasks).push(task.abort_handle());
                s
            }
        };
        f[5] = sock.local_addr().unwrap().port().to_string();
        c.candidate = f.join(" ");
        c
    }
}
