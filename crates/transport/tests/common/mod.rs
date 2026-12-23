//! Broken networks for the recovery tests, without touching the WebRTC
//! library: a TURN server that can restart, and a UDP path that can be cut.

// Helpers outside `#[test]` functions panic on failure too: a test module.
#![allow(clippy::unwrap_used)]

use rapport_transport::IceCandidate;
use rtc::stun::attributes::{ATTR_NONCE, ATTR_REALM, ATTR_USERNAME};
use rtc::stun::error_code::{
    CODE_ALLOC_MISMATCH, CODE_STALE_NONCE, CODE_UNAUTHORIZED, ErrorCode as StunError,
};
use rtc::stun::integrity::MessageIntegrity;
use rtc::stun::message::{
    CLASS_ERROR_RESPONSE, CLASS_INDICATION, CLASS_SUCCESS_RESPONSE, Getter, METHOD_ALLOCATE,
    METHOD_CHANNEL_BIND, METHOD_CREATE_PERMISSION, METHOD_DATA, METHOD_REFRESH, METHOD_SEND,
    Message, MessageType, Setter, TransactionId,
};
use rtc::stun::textattrs::{Nonce, Realm, Username};
use rtc::turn::proto::channum::ChannelNumber;
use rtc::turn::proto::data::Data;
use rtc::turn::proto::lifetime::Lifetime;
use rtc::turn::proto::peeraddr::PeerAddress;
use rtc::turn::proto::relayaddr::RelayedAddress;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

pub const USER: &str = "1:abc:C";
pub const PASSWORD: &str = "secret";
const REALM: &str = "turn.test";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// How a client is reached: its datagrams or its TCP connection.
#[derive(Clone)]
enum Writer {
    Udp(Arc<UdpSocket>, SocketAddr),
    Tcp(mpsc::UnboundedSender<Vec<u8>>),
}

impl Writer {
    async fn send(&self, mut msg: Vec<u8>) {
        match self {
            Writer::Udp(s, to) => {
                let _ = s.send_to(&msg, to).await;
            }
            Writer::Tcp(tx) => {
                // ChannelData is padded on a stream (RFC 8656 §12.5).
                msg.resize(msg.len().next_multiple_of(4), 0);
                let _ = tx.send(msg);
            }
        }
    }
}

#[derive(Default)]
struct Channels {
    peers: HashMap<u16, SocketAddr>,
    numbers: HashMap<SocketAddr, u16>,
}

struct Allocation {
    relay: Arc<UdpSocket>,
    channels: Arc<Mutex<Channels>>,
    task: AbortHandle,
}

impl Drop for Allocation {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Default)]
struct State {
    generation: u32,
    /// By transport and client address: TURN's 5-tuple.
    allocations: HashMap<(bool, SocketAddr), Allocation>,
    connections: Vec<AbortHandle>,
    relays: HashSet<SocketAddr>,
    made: usize,
    released: usize,
}

/// A TURN server on this computer that really relays, over UDP and TCP, but
/// only between its own relay addresses. The peers would otherwise learn each
/// other's real addresses from the packets and leave the relay out.
pub struct TurnServer {
    addr: SocketAddr,
    state: Arc<Mutex<State>>,
    tasks: Vec<AbortHandle>,
}

impl Drop for TurnServer {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
        self.restart();
    }
}

impl TurnServer {
    pub async fn start() -> Self {
        // The same port for both, as coturn has it.
        let (udp, tcp) = loop {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            if let Ok(tcp) = TcpListener::bind(udp.local_addr().unwrap()).await {
                break (Arc::new(udp), tcp);
            }
        };
        let addr = udp.local_addr().unwrap();
        let state = Arc::new(Mutex::new(State::default()));
        let st = state.clone();
        let over_udp = tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            loop {
                // Windows reports a send to a closed port here: go on.
                if let Ok((n, from)) = udp.recv_from(&mut buf).await {
                    let w = Writer::Udp(udp.clone(), from);
                    serve(&st, (false, from), &w, &buf[..n]).await;
                }
            }
        });
        let st = state.clone();
        let over_tcp = tokio::spawn(async move {
            while let Ok((conn, from)) = tcp.accept().await {
                let task = tokio::spawn(connection(st.clone(), conn, from));
                lock(&st).connections.push(task.abort_handle());
            }
        });
        Self {
            addr,
            state,
            tasks: vec![over_udp.abort_handle(), over_tcp.abort_handle()],
        }
    }

    pub fn url(&self, transport: &str) -> String {
        format!("turn:{}?transport={transport}", self.addr)
    }

    /// What a client sees of a server restart: its allocations are gone,
    /// its connections closed, its nonce stale.
    pub fn restart(&self) {
        let mut s = lock(&self.state);
        s.generation += 1;
        s.allocations.clear();
        for c in s.connections.drain(..) {
            c.abort();
        }
    }

    /// Allocations made and released so far.
    pub fn counts(&self) -> (usize, usize) {
        let s = lock(&self.state);
        (s.made, s.released)
    }
}

async fn connection(state: Arc<Mutex<State>>, conn: TcpStream, from: SocketAddr) {
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (mut r, mut w) = conn.into_split();
    let writer = Writer::Tcp(tx);
    let read = async {
        loop {
            let mut msg = vec![0u8; 4];
            if r.read_exact(&mut msg).await.is_err() {
                return;
            }
            let len = usize::from(u16::from_be_bytes([msg[2], msg[3]]));
            let wire = if msg[0] >> 6 == 1 {
                (4 + len).next_multiple_of(4)
            } else {
                20 + len
            };
            msg.resize(wire, 0);
            if r.read_exact(&mut msg[4..]).await.is_err() {
                return;
            }
            serve(&state, (true, from), &writer, &msg).await;
        }
    };
    let write = async {
        while let Some(m) = rx.recv().await {
            if w.write_all(&m).await.is_err() {
                return;
            }
        }
    };
    tokio::select! {
        () = read => {}
        () = write => {}
    }
    // The allocation goes with its connection.
    lock(&state).allocations.remove(&(true, from));
}

fn reply(request: &Message, class: rtc::stun::message::MessageClass) -> Vec<Box<dyn Setter>> {
    vec![
        Box::new(request.transaction_id),
        Box::new(MessageType::new(request.typ.method, class)),
    ]
}

fn refusal(request: &Message, code: StunError, nonce: &str) -> Vec<u8> {
    let mut parts = reply(request, CLASS_ERROR_RESPONSE);
    parts.push(Box::new(code));
    parts.push(Box::new(Realm::new(ATTR_REALM, REALM.into())));
    parts.push(Box::new(Nonce::new(ATTR_NONCE, nonce.into())));
    let mut m = Message::new();
    m.build(&parts).unwrap();
    m.raw
}

fn success(request: &Message, more: Vec<Box<dyn Setter>>) -> Vec<u8> {
    let mut parts = reply(request, CLASS_SUCCESS_RESPONSE);
    parts.extend(more);
    let mut m = Message::new();
    m.build(&parts).unwrap();
    let mut user = Username::new(ATTR_USERNAME, String::new());
    user.get_from(request).unwrap();
    let provider = rtc::crypto::default_provider().unwrap();
    MessageIntegrity::new_long_term_integrity_with_provider(
        user.text,
        REALM.into(),
        PASSWORD.into(),
        provider.crypto(),
    )
    .unwrap()
    .add_to(&mut m)
    .unwrap();
    m.raw
}

async fn serve(state: &Arc<Mutex<State>>, key: (bool, SocketAddr), w: &Writer, msg: &[u8]) {
    let find = || {
        lock(state)
            .allocations
            .get(&key)
            .map(|a| (a.relay.clone(), a.channels.clone()))
    };
    if msg.len() >= 4 && msg[0] >> 6 == 1 {
        let number = u16::from_be_bytes([msg[0], msg[1]]);
        let len = usize::from(u16::from_be_bytes([msg[2], msg[3]]));
        if let Some((relay, channels)) = find() {
            let peer = lock(&channels).peers.get(&number).copied();
            if let (Some(peer), Some(data)) = (peer, msg.get(4..4 + len)) {
                let _ = relay.send_to(data, peer).await;
            }
        }
        return;
    }
    let mut m = Message::new();
    m.raw = msg.to_vec();
    if m.decode().is_err() {
        return;
    }
    let mut peer = PeerAddress::default();
    let has_peer = peer.get_from(&m).is_ok();
    let peer = SocketAddr::new(peer.ip, peer.port);
    if m.typ.method == METHOD_SEND {
        let mut data = Data::default();
        if let (true, Ok(()), Some((relay, _))) = (has_peer, data.get_from(&m), find()) {
            let _ = relay.send_to(&data.0, peer).await;
        }
        return;
    }
    let nonce = format!("nonce-{}", lock(state).generation);
    let mut got = Nonce::new(ATTR_NONCE, String::new());
    let answer = if got.get_from(&m).is_err() {
        refusal(&m, CODE_UNAUTHORIZED, &nonce)
    } else if got.text != nonce {
        refusal(&m, CODE_STALE_NONCE, &nonce)
    } else if m.typ.method == METHOD_ALLOCATE {
        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = relay.local_addr().unwrap();
        let channels = Arc::new(Mutex::new(Channels::default()));
        let task = tokio::spawn(from_peers(
            state.clone(),
            relay.clone(),
            channels.clone(),
            w.clone(),
        ));
        let mut s = lock(state);
        s.made += 1;
        s.relays.insert(addr);
        s.allocations.insert(
            key,
            Allocation {
                relay,
                channels,
                task: task.abort_handle(),
            },
        );
        success(
            &m,
            vec![
                Box::new(RelayedAddress {
                    ip: addr.ip(),
                    port: addr.port(),
                }),
                Box::new(Lifetime(Duration::from_secs(600))),
            ],
        )
    } else if let Some((_, channels)) = find() {
        match m.typ.method {
            METHOD_REFRESH => {
                let mut l = Lifetime::default();
                let release = l.get_from(&m).is_ok() && l.0.is_zero();
                if release {
                    let mut s = lock(state);
                    s.allocations.remove(&key);
                    s.released += 1;
                }
                let left = if release { 0 } else { 600 };
                success(&m, vec![Box::new(Lifetime(Duration::from_secs(left)))])
            }
            METHOD_CREATE_PERMISSION => success(&m, Vec::new()),
            METHOD_CHANNEL_BIND => {
                let mut n = ChannelNumber::default();
                n.get_from(&m).unwrap();
                let mut c = lock(&channels);
                c.peers.insert(n.0, peer);
                c.numbers.insert(peer, n.0);
                success(&m, Vec::new())
            }
            _ => return,
        }
    } else {
        refusal(&m, CODE_ALLOC_MISMATCH, &nonce)
    };
    w.send(answer).await;
}

/// Relays what peers send to the allocation's address.
async fn from_peers(
    state: Arc<Mutex<State>>,
    relay: Arc<UdpSocket>,
    channels: Arc<Mutex<Channels>>,
    w: Writer,
) {
    let mut buf = vec![0u8; 65_536];
    loop {
        let Ok((n, from)) = relay.recv_from(&mut buf).await else {
            continue;
        };
        if !lock(&state).relays.contains(&from) {
            continue;
        }
        let number = lock(&channels).numbers.get(&from).copied();
        let msg = if let Some(c) = number {
            let mut v = c.to_be_bytes().to_vec();
            v.extend_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
            v.extend_from_slice(&buf[..n]);
            v
        } else {
            let mut m = Message::new();
            m.build(&[
                Box::new(TransactionId::new()),
                Box::new(MessageType::new(METHOD_DATA, CLASS_INDICATION)),
                Box::new(PeerAddress {
                    ip: from.ip(),
                    port: from.port(),
                }),
                Box::new(Data(buf[..n].to_vec())),
            ])
            .unwrap();
            m.raw
        };
        w.send(msg).await;
    }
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
