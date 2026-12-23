//! A UDP path between two peers on this computer that can be cut.

// Helpers outside `#[test]` functions panic on failure too: a test module.
#![allow(clippy::unwrap_used)]

use rapport_transport::IceCandidate;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::net::UdpSocket;
use tokio::task::AbortHandle;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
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
                        if lost.load(Ordering::SeqCst) {
                            continue;
                        }
                        // It arrives from the address the receiver knows.
                        let as_known = lock(&ends).get(&from).cloned();
                        if let Some(s) = as_known {
                            let _ = s.send_to(&buf[..n], real).await;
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
