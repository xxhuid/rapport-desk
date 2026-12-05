//! Shared server state: who is online, live sessions, presence watchers
//! (`docs/protocol.md` §4.3–§4.5).
//!
//! All state sits behind one mutex that is never held across an `.await`.
//! Messages to a connection go through its [`Outbox`]; a connection that
//! cannot keep up is told to close instead of buffering without bound.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use prost::Message as _;
use rapport_protocol::device_id::DeviceId;
use rapport_protocol::v1::{
    ConnectRequest, ErrorCode, PeerContext, PeerEnvelope, Presence, SignalMessage, peer_envelope,
    signal_message,
};
use tokio::sync::{Notify, mpsc};

use crate::config::Config;
use crate::limits::{MemoryLimiter, RateLimit, TokenBucket};
use crate::store::Store;
use crate::turn::{self, Side};

/// Length of a session ID (`docs/protocol.md` §2.3).
pub const SESSION_ID_LEN: usize = 16;
pub type SessionId = [u8; SESSION_ID_LEN];

/// Queue depth per connection before it is considered too slow.
const OUTBOX_DEPTH: usize = 256;
/// A session the agent has not answered: destroyed after this much silence.
const PENDING_IDLE: Duration = Duration::from_secs(60);
/// Kept after `Hangup` / `ConnectReject` so the last messages get through.
const CLOSING_GRACE: Duration = Duration::from_secs(10);
/// An accepted session ends when either side has been offline this long.
const OFFLINE_LIMIT: Duration = Duration::from_secs(10 * 60);
/// Hard cap on an accepted session's lifetime.
const MAX_SESSION_AGE: Duration = Duration::from_secs(24 * 3600);
/// `TurnRefresh`: at most 2 per session per minute (§6.5).
const TURN_REFRESH_PER_MIN: u32 = 2;

/// Something to deliver to one connection.
#[derive(Debug)]
pub enum Outbound {
    Message(SignalMessage),
    /// Send this error, then close the connection.
    Close(ErrorCode),
}

/// The sending half of a connection's queue.
#[derive(Debug, Clone)]
pub struct Outbox {
    tx: mpsc::Sender<Outbound>,
    kill: Arc<Notify>,
}

impl Outbox {
    pub fn new() -> (Self, mpsc::Receiver<Outbound>, Arc<Notify>) {
        let (tx, rx) = mpsc::channel(OUTBOX_DEPTH);
        let kill = Arc::new(Notify::new());
        (
            Self {
                tx,
                kill: Arc::clone(&kill),
            },
            rx,
            kill,
        )
    }

    /// Queues `item`. If the queue is full or gone, asks the connection to
    /// close and returns `false`.
    pub fn send(&self, item: Outbound) -> bool {
        match self.tx.try_send(item) {
            Ok(()) => true,
            Err(_) => {
                self.kill.notify_one();
                false
            }
        }
    }
}

/// An error to report to the sender of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reject {
    pub code: ErrorCode,
    pub retry_after_s: u32,
    pub session_id: Vec<u8>,
    /// Close the connection after reporting (malformed input).
    pub fatal: bool,
    /// English, for the log only.
    pub debug: &'static str,
}

impl Reject {
    pub fn new(code: ErrorCode, debug: &'static str) -> Self {
        Self {
            code,
            retry_after_s: 0,
            session_id: Vec::new(),
            fatal: false,
            debug,
        }
    }

    pub fn fatal(code: ErrorCode, debug: &'static str) -> Self {
        Self {
            fatal: true,
            ..Self::new(code, debug)
        }
    }

    fn session(mut self, id: &[u8]) -> Self {
        self.session_id = id.to_vec();
        self
    }

    fn retry(mut self, s: u32) -> Self {
        self.retry_after_s = s;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// `ConnectRequest` forwarded; the agent has not answered.
    Pending,
    Accepted,
}

#[derive(Debug)]
struct Session {
    controller: String,
    agent: String,
    phase: Phase,
    created: Instant,
    last_progress: Instant,
    closing_at: Option<Instant>,
    offline_since: [Option<Instant>; 2],
    turn_refresh: TokenBucket,
}

impl Session {
    fn other(&self, me: &str) -> Option<&str> {
        if me == self.controller {
            Some(&self.agent)
        } else if me == self.agent {
            Some(&self.controller)
        } else {
            None
        }
    }

    fn involves(&self, device: &str) -> bool {
        self.controller == device || self.agent == device
    }
}

#[derive(Debug)]
struct OnlineEntry {
    conn_id: u64,
    out: Outbox,
}

#[derive(Debug, Default)]
struct State {
    online: HashMap<String, OnlineEntry>,
    sessions: HashMap<SessionId, Session>,
    /// target device → watching connections.
    watchers: HashMap<String, HashMap<u64, Outbox>>,
}

/// What [`Hub::route`] did beyond forwarding.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Routed {
    /// The agent accepted: record the pair and hand out TURN credentials.
    pub accepted: Option<(String, String, SessionId)>,
}

pub struct Hub {
    pub config: Arc<Config>,
    pub store: Arc<dyn Store>,
    state: Mutex<State>,
    ip_connections: Mutex<HashMap<IpAddr, u32>>,
    pub register_limit: Box<dyn RateLimit<IpAddr>>,
    connect_ip_limit: Box<dyn RateLimit<IpAddr>>,
    connect_target_limit: Box<dyn RateLimit<String>>,
    next_conn_id: AtomicU64,
}

impl Hub {
    pub fn new(config: Arc<Config>, store: Arc<dyn Store>) -> Self {
        let l = &config.limits;
        let minute = Duration::from_secs(60);
        Self {
            register_limit: Box::new(MemoryLimiter::per(
                l.registrations_per_ip_per_hour,
                Duration::from_secs(3600),
            )),
            connect_ip_limit: Box::new(MemoryLimiter::per(
                l.connect_requests_per_ip_per_min,
                minute,
            )),
            connect_target_limit: Box::new(MemoryLimiter::per(
                l.connect_requests_per_target_per_min,
                minute,
            )),
            config,
            store,
            state: Mutex::new(State::default()),
            ip_connections: Mutex::new(HashMap::new()),
            next_conn_id: AtomicU64::new(1),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn next_conn_id(&self) -> u64 {
        self.next_conn_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Counts a new connection from `ip`; `None` if the IP is at its limit.
    /// The guard releases the slot when dropped.
    pub fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<IpGuard> {
        let mut map = self
            .ip_connections
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let n = map.entry(ip).or_insert(0);
        if *n >= self.config.limits.max_connections_per_ip {
            return None;
        }
        *n += 1;
        Some(IpGuard {
            hub: Arc::clone(self),
            ip,
        })
    }

    /// Marks `device` online on connection `conn_id`. An older connection of
    /// the same device is told `REPLACED_BY_NEW_LOGIN` and closed (§4.2).
    pub fn go_online(&self, device: &str, conn_id: u64, out: Outbox) {
        let mut st = self.lock();
        if let Some(old) = st
            .online
            .insert(device.to_owned(), OnlineEntry { conn_id, out })
        {
            old.out.send(Outbound::Close(ErrorCode::ReplacedByNewLogin));
        }
        notify_presence(&st, device, true);
    }

    /// Removes `device` only if it is still registered by this connection,
    /// so a reconnect that already replaced it is not undone (§4.2).
    pub fn go_offline(&self, device: &str, conn_id: u64) {
        let mut st = self.lock();
        if st.online.get(device).is_some_and(|e| e.conn_id == conn_id) {
            st.online.remove(device);
            notify_presence(&st, device, false);
        }
    }

    pub fn is_online(&self, device: &str) -> bool {
        self.lock().online.contains_key(device)
    }

    /// Adds a presence watcher and returns the target's current state.
    pub fn watch(&self, conn_id: u64, out: &Outbox, target: &str) -> bool {
        let mut st = self.lock();
        st.watchers
            .entry(target.to_owned())
            .or_default()
            .insert(conn_id, out.clone());
        st.online.contains_key(target)
    }

    pub fn unwatch(&self, conn_id: u64, target: &str) {
        let mut st = self.lock();
        if let Some(w) = st.watchers.get_mut(target) {
            w.remove(&conn_id);
            if w.is_empty() {
                st.watchers.remove(target);
            }
        }
    }

    /// Sends to `device` if it is online.
    pub fn send_to(&self, device: &str, msg: SignalMessage) -> bool {
        let st = self.lock();
        st.online
            .get(device)
            .is_some_and(|e| e.out.send(Outbound::Message(msg)))
    }

    /// Forwards a `PeerEnvelope` from `me` (§4.5). `from_device_id` is
    /// overwritten and a client-supplied `peer_context` dropped.
    pub fn route(
        &self,
        me: &str,
        me_ip: IpAddr,
        mut env: PeerEnvelope,
        now: Instant,
    ) -> Result<Routed, Reject> {
        let session_id: SessionId = env
            .session_id
            .as_slice()
            .try_into()
            .map_err(|_| Reject::fatal(ErrorCode::MalformedMessage, "session_id length"))?;
        let to = canonical_device_id(&env.to_device_id)
            .ok_or_else(|| Reject::fatal(ErrorCode::MalformedMessage, "to_device_id"))?;
        let Some(body) = env.body.as_ref() else {
            return Err(Reject::fatal(ErrorCode::MalformedMessage, "empty body"));
        };
        env.from_device_id = me.to_owned();
        env.peer_context = None;

        if let peer_envelope::Body::ConnectRequest(raw) = body {
            let request = ConnectRequest::decode(raw.as_slice())
                .map_err(|_| Reject::fatal(ErrorCode::MalformedMessage, "connect_request"))?;
            if request.target_device_id != to {
                return Err(Reject::fatal(
                    ErrorCode::MalformedMessage,
                    "target_device_id differs from to_device_id",
                ));
            }
            return self
                .open_session(me, me_ip, &to, session_id, env, now)
                .map(|()| Routed::default());
        }

        let mut st = self.lock();
        let unknown =
            || Reject::new(ErrorCode::SessionUnknown, "no such session").session(&session_id);
        let session = st.sessions.get_mut(&session_id).ok_or_else(unknown)?;
        if session.other(me) != Some(to.as_str()) {
            return Err(unknown());
        }
        let mut routed = Routed::default();
        let from_agent = me == session.agent;
        match body {
            peer_envelope::Body::ConnectAccept(_) | peer_envelope::Body::ConnectReject(_)
                if !(from_agent && session.phase == Phase::Pending) =>
            {
                return Err(
                    Reject::new(ErrorCode::UnexpectedMessage, "answer out of place")
                        .session(&session_id),
                );
            }
            peer_envelope::Body::ConnectAccept(_) => {
                session.phase = Phase::Accepted;
                routed.accepted = Some((
                    session.controller.clone(),
                    session.agent.clone(),
                    session_id,
                ));
            }
            peer_envelope::Body::ConnectReject(_) | peer_envelope::Body::Hangup(_) => {
                session.closing_at.get_or_insert(now + CLOSING_GRACE);
            }
            _ => {}
        }
        session.last_progress = now;
        let delivered = st.online.get(&to).is_some_and(|e| {
            e.out.send(Outbound::Message(SignalMessage {
                body: Some(signal_message::Body::Peer(env)),
            }))
        });
        if delivered {
            Ok(routed)
        } else {
            Err(Reject::new(ErrorCode::PeerOffline, "peer offline").session(&session_id))
        }
    }

    fn open_session(
        &self,
        me: &str,
        me_ip: IpAddr,
        to: &str,
        session_id: SessionId,
        mut env: PeerEnvelope,
        now: Instant,
    ) -> Result<(), Reject> {
        if me == to {
            return Err(Reject::new(ErrorCode::UnexpectedMessage, "connect to self"));
        }
        self.connect_ip_limit
            .check(&me_ip, now)
            .and_then(|()| self.connect_target_limit.check(&to.to_owned(), now))
            .map_err(|s| {
                Reject::new(ErrorCode::RateLimited, "connect request rate")
                    .retry(s)
                    .session(&session_id)
            })?;

        let mut st = self.lock();
        if st.sessions.contains_key(&session_id) {
            return Err(
                Reject::new(ErrorCode::UnexpectedMessage, "session_id in use").session(&session_id),
            );
        }
        let max = self.config.limits.max_sessions_per_device;
        for device in [me, to] {
            if st.sessions.values().filter(|s| s.involves(device)).count() >= max {
                return Err(Reject::new(ErrorCode::RateLimited, "too many sessions")
                    .retry(60)
                    .session(&session_id));
            }
        }
        // An unknown target and an offline one look the same (§10, code 31).
        let Some(target) = st.online.get(to) else {
            return Err(Reject::new(ErrorCode::PeerOffline, "peer offline").session(&session_id));
        };
        env.peer_context = Some(PeerContext {
            controller_device_id: me.to_owned(),
            controller_ip: me_ip.to_string(),
            controller_country: String::new(),
        });
        let delivered = target.out.send(Outbound::Message(SignalMessage {
            body: Some(signal_message::Body::Peer(env)),
        }));
        if !delivered {
            return Err(Reject::new(ErrorCode::PeerOffline, "peer offline").session(&session_id));
        }
        st.sessions.insert(
            session_id,
            Session {
                controller: me.to_owned(),
                agent: to.to_owned(),
                phase: Phase::Pending,
                created: now,
                last_progress: now,
                closing_at: None,
                offline_since: [None, None],
                turn_refresh: TokenBucket::new(
                    TURN_REFRESH_PER_MIN,
                    TURN_REFRESH_PER_MIN,
                    Duration::from_secs(60),
                    now,
                ),
            },
        );
        Ok(())
    }

    /// Sends fresh TURN credentials for an accepted session to both sides.
    pub fn issue_turn(&self, controller: &str, agent: &str, session_id: &SessionId, now_s: u64) {
        let expires = now_s.saturating_add(self.config.limits.turn_ttl_s);
        for (device, side) in [(controller, Side::Controller), (agent, Side::Agent)] {
            let creds = turn::credentials(
                &self.config.turn_secret,
                &self.config.turn_servers,
                session_id,
                side,
                expires,
            );
            self.send_to(
                device,
                SignalMessage {
                    body: Some(signal_message::Body::TurnCredentials(creds)),
                },
            );
        }
    }

    /// `TurnRefresh` from `me` (§6.5): returns the two parties to re-issue for.
    pub fn turn_refresh(
        &self,
        me: &str,
        session_id: &[u8],
        now: Instant,
    ) -> Result<(String, String, SessionId), Reject> {
        let id: SessionId = session_id
            .try_into()
            .map_err(|_| Reject::fatal(ErrorCode::MalformedMessage, "session_id length"))?;
        let mut st = self.lock();
        let unknown = || Reject::new(ErrorCode::SessionUnknown, "no such session").session(&id);
        let s = st.sessions.get_mut(&id).ok_or_else(unknown)?;
        if s.other(me).is_none() || s.phase != Phase::Accepted || s.closing_at.is_some() {
            return Err(unknown());
        }
        s.turn_refresh.try_take(now).map_err(|w| {
            Reject::new(ErrorCode::RateLimited, "turn refresh rate")
                .retry(w)
                .session(&id)
        })?;
        Ok((s.controller.clone(), s.agent.clone(), id))
    }

    /// Ends sessions per §4.5 and forgets idle rate-limit state.
    pub fn sweep(&self, now: Instant) {
        {
            let mut st = self.lock();
            let State {
                online, sessions, ..
            } = &mut *st;
            sessions.retain(|_, s| {
                if s.closing_at.is_some_and(|t| now >= t) {
                    return false;
                }
                match s.phase {
                    Phase::Pending => now.saturating_duration_since(s.last_progress) < PENDING_IDLE,
                    Phase::Accepted => {
                        if now.saturating_duration_since(s.created) >= MAX_SESSION_AGE {
                            return false;
                        }
                        for (i, device) in [&s.controller, &s.agent].into_iter().enumerate() {
                            if online.contains_key(device.as_str()) {
                                s.offline_since[i] = None;
                            } else {
                                let since = *s.offline_since[i].get_or_insert(now);
                                if now.saturating_duration_since(since) >= OFFLINE_LIMIT {
                                    return false;
                                }
                            }
                        }
                        true
                    }
                }
            });
        }
        self.register_limit.prune(now);
        self.connect_ip_limit.prune(now);
        self.connect_target_limit.prune(now);
    }

    #[cfg(test)]
    pub fn session_count(&self) -> usize {
        self.lock().sessions.len()
    }
}

/// Releases a per-IP connection slot when dropped.
pub struct IpGuard {
    hub: Arc<Hub>,
    ip: IpAddr,
}

impl Drop for IpGuard {
    fn drop(&mut self) {
        let mut map = self
            .hub
            .ip_connections
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(n) = map.get_mut(&self.ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

fn notify_presence(st: &State, device: &str, online: bool) {
    if let Some(watchers) = st.watchers.get(device) {
        for out in watchers.values() {
            out.send(Outbound::Message(SignalMessage {
                body: Some(signal_message::Body::Presence(Presence {
                    device_id: device.to_owned(),
                    online,
                })),
            }));
        }
    }
}

/// A device ID exactly as the server issues it (digits only, valid check
/// digit). Returns `None` for anything else.
pub fn canonical_device_id(s: &str) -> Option<String> {
    let id = DeviceId::parse(s).ok()?;
    (id.as_str() == s).then(|| s.to_owned())
}

/// Connection IDs of the watchers of one device, for tests.
#[cfg(test)]
impl Hub {
    pub fn watcher_ids(&self, device: &str) -> std::collections::HashSet<u64> {
        self.lock()
            .watchers
            .get(device)
            .map(|w| w.keys().copied().collect())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{FileConfig, TurnSecret};
    use crate::store::SqliteStore;
    use rapport_protocol::v1::{ConnectAccept, Hangup, Sealed};

    const C: &str = "12345678903";
    const A: &str = "23456789017";

    fn hub() -> Hub {
        hub_with(|_| {})
    }

    fn hub_with(tweak: impl FnOnce(&mut crate::config::Limits)) -> Hub {
        let file: FileConfig = toml::from_str(
            r#"
            database = ":memory:"
            server_id = "t"
            [turn]
            secret_files = ["unused"]
            "#,
        )
        .expect("toml");
        let mut cfg = Config::from_file(file, TurnSecret::new(b"s".to_vec())).expect("cfg");
        tweak(&mut cfg.limits);
        Hub::new(
            Arc::new(cfg),
            Arc::new(SqliteStore::in_memory().expect("db")),
        )
    }

    fn online(h: &Hub, device: &str, conn: u64) -> mpsc::Receiver<Outbound> {
        let (out, rx, _) = Outbox::new();
        h.go_online(device, conn, out);
        rx
    }

    fn request(sid: u8, to: &str) -> PeerEnvelope {
        PeerEnvelope {
            session_id: vec![sid; 16],
            from_device_id: "99999999999".into(),
            to_device_id: to.into(),
            body: Some(peer_envelope::Body::ConnectRequest(
                ConnectRequest {
                    target_device_id: to.into(),
                    controller_pk: vec![1; 32],
                    ..Default::default()
                }
                .encode_to_vec(),
            )),
            piggyback_sealed: vec![],
            peer_context: Some(PeerContext {
                controller_device_id: "forged".into(),
                controller_ip: "6.6.6.6".into(),
                controller_country: "XX".into(),
            }),
        }
    }

    fn env(sid: u8, to: &str, body: peer_envelope::Body) -> PeerEnvelope {
        PeerEnvelope {
            session_id: vec![sid; 16],
            to_device_id: to.into(),
            body: Some(body),
            ..Default::default()
        }
    }

    fn accept() -> peer_envelope::Body {
        peer_envelope::Body::ConnectAccept(ConnectAccept::default().encode_to_vec())
    }

    fn sealed() -> peer_envelope::Body {
        peer_envelope::Body::Sealed(Sealed {
            seq: 0,
            ciphertext: vec![1, 2, 3],
        })
    }

    fn peer(rx: &mut mpsc::Receiver<Outbound>) -> PeerEnvelope {
        match rx.try_recv() {
            Ok(Outbound::Message(SignalMessage {
                body: Some(signal_message::Body::Peer(e)),
            })) => e,
            other => panic!("expected a peer envelope, got {other:?}"),
        }
    }

    fn ip() -> IpAddr {
        IpAddr::from([10, 0, 0, 1])
    }

    #[test]
    fn request_is_forwarded_with_server_filled_fields() {
        let h = hub();
        let _c = online(&h, C, 1);
        let mut a = online(&h, A, 2);
        let now = Instant::now();
        h.route(C, ip(), request(1, A), now).expect("routed");
        let got = peer(&mut a);
        assert_eq!(got.from_device_id, C);
        let ctx = got.peer_context.expect("context added");
        assert_eq!(ctx.controller_device_id, C);
        assert_eq!(ctx.controller_ip, "10.0.0.1");
        assert_eq!(ctx.controller_country, "");
    }

    #[test]
    fn only_session_parties_can_talk() {
        let h = hub();
        let _c = online(&h, C, 1);
        let mut a = online(&h, A, 2);
        let now = Instant::now();
        h.route(C, ip(), request(1, A), now).expect("routed");
        peer(&mut a);
        // A third device cannot inject into the session.
        let x = "34567890123";
        let err = h
            .route(x, ip(), env(1, A, sealed()), now)
            .expect_err("rejected");
        assert_eq!(err.code, ErrorCode::SessionUnknown);
        // Unknown session.
        let err = h
            .route(C, ip(), env(9, A, sealed()), now)
            .expect_err("rejected");
        assert_eq!(err.code, ErrorCode::SessionUnknown);
        // Only A may answer.
        let err = h
            .route(C, ip(), env(1, A, accept()), now)
            .expect_err("rejected");
        assert_eq!(err.code, ErrorCode::UnexpectedMessage);
        let err = h
            .route(A, ip(), env(1, C, accept()), now)
            .map(|r| r.accepted.is_some());
        assert_eq!(err, Ok(true));
        // A second accept is out of place.
        let err = h
            .route(A, ip(), env(1, C, accept()), now)
            .expect_err("rejected");
        assert_eq!(err.code, ErrorCode::UnexpectedMessage);
    }

    #[test]
    fn malformed_envelopes_are_fatal() {
        let h = hub();
        let _c = online(&h, C, 1);
        let now = Instant::now();
        let mut bad = request(1, A);
        bad.session_id = vec![0; 15];
        assert!(h.route(C, ip(), bad, now).expect_err("bad").fatal);
        let mut bad = request(1, A);
        bad.to_device_id = "123 4567 8903".into();
        assert!(h.route(C, ip(), bad, now).expect_err("bad").fatal);
        let mut bad = request(1, A);
        bad.body = None;
        assert!(h.route(C, ip(), bad, now).expect_err("bad").fatal);
        let mut bad = request(1, A);
        bad.body = Some(peer_envelope::Body::ConnectRequest(vec![0xff, 0xff]));
        assert!(h.route(C, ip(), bad, now).expect_err("bad").fatal);
        // target_device_id inside must match the envelope.
        let mut bad = request(1, A);
        bad.to_device_id = "34567890123".into();
        assert!(h.route(C, ip(), bad, now).expect_err("bad").fatal);
    }

    #[test]
    fn offline_and_unknown_targets_look_the_same() {
        let h = hub();
        let _c = online(&h, C, 1);
        let err = h
            .route(C, ip(), request(1, A), Instant::now())
            .expect_err("offline");
        assert_eq!(err.code, ErrorCode::PeerOffline);
        assert_eq!(err.session_id, vec![1; 16]);
        assert_eq!(h.session_count(), 0);
    }

    #[test]
    fn duplicate_session_id_is_refused() {
        let h = hub();
        let _c = online(&h, C, 1);
        let _a = online(&h, A, 2);
        let now = Instant::now();
        h.route(C, ip(), request(1, A), now).expect("first");
        let err = h.route(C, ip(), request(1, A), now).expect_err("dup");
        assert_eq!(err.code, ErrorCode::UnexpectedMessage);
    }

    #[test]
    fn pending_session_expires_after_silence() {
        let h = hub();
        let _c = online(&h, C, 1);
        let _a = online(&h, A, 2);
        let t0 = Instant::now();
        h.route(C, ip(), request(1, A), t0).expect("routed");
        h.sweep(t0 + Duration::from_secs(59));
        assert_eq!(h.session_count(), 1);
        h.sweep(t0 + Duration::from_secs(60));
        assert_eq!(h.session_count(), 0);
    }

    #[test]
    fn accepted_session_survives_silence_and_ends_on_hangup() {
        let h = hub();
        let _c = online(&h, C, 1);
        let _a = online(&h, A, 2);
        let t0 = Instant::now();
        h.route(C, ip(), request(1, A), t0).expect("routed");
        h.route(A, ip(), env(1, C, accept()), t0).expect("accept");
        h.sweep(t0 + Duration::from_secs(3600));
        assert_eq!(h.session_count(), 1);
        let t1 = t0 + Duration::from_secs(3600);
        h.route(
            C,
            ip(),
            env(1, A, peer_envelope::Body::Hangup(Hangup::default())),
            t1,
        )
        .expect("hangup");
        // Still forwards for the grace period.
        h.route(A, ip(), env(1, C, sealed()), t1 + Duration::from_secs(5))
            .expect("last words");
        h.sweep(t1 + Duration::from_secs(10));
        assert_eq!(h.session_count(), 0);
    }

    #[test]
    fn accepted_session_ends_when_a_side_stays_offline() {
        let h = hub();
        let _c = online(&h, C, 1);
        let _a = online(&h, A, 2);
        let t0 = Instant::now();
        h.route(C, ip(), request(1, A), t0).expect("routed");
        h.route(A, ip(), env(1, C, accept()), t0).expect("accept");
        h.go_offline(C, 1);
        h.sweep(t0);
        h.sweep(t0 + Duration::from_secs(9 * 60));
        assert_eq!(h.session_count(), 1);
        h.sweep(t0 + Duration::from_secs(10 * 60));
        assert_eq!(h.session_count(), 0);
    }

    #[test]
    fn accepted_session_has_a_maximum_age() {
        let h = hub();
        let _c = online(&h, C, 1);
        let _a = online(&h, A, 2);
        let t0 = Instant::now();
        h.route(C, ip(), request(1, A), t0).expect("routed");
        h.route(A, ip(), env(1, C, accept()), t0).expect("accept");
        h.sweep(t0 + MAX_SESSION_AGE);
        assert_eq!(h.session_count(), 0);
    }

    #[test]
    fn session_limit_per_device() {
        let h = hub();
        let _c = online(&h, C, 1);
        let _a = online(&h, A, 2);
        let now = Instant::now();
        let max = h.config.limits.max_sessions_per_device;
        for i in 0..max {
            h.route(C, ip(), request(u8::try_from(i).expect("small"), A), now)
                .expect("under limit");
        }
        let err = h.route(C, ip(), request(200, A), now).expect_err("limit");
        assert_eq!(err.code, ErrorCode::RateLimited);
    }

    #[test]
    fn connect_requests_are_rate_limited_per_target() {
        let h = hub_with(|l| l.max_sessions_per_device = 100);
        let _a = online(&h, A, 2);
        let now = Instant::now();
        let mut refused = None;
        // Different controllers and IPs, same target: 20 per minute.
        for i in 0..25u8 {
            let c = rapport_protocol::device_id::DeviceId::from_body(&format!(
                "1{:09}",
                100 + u32::from(i)
            ))
            .expect("id");
            let _rx = online(&h, c.as_str(), 100 + u64::from(i));
            if let Err(e) = h.route(c.as_str(), IpAddr::from([10, 0, 1, i]), request(i, A), now) {
                refused.get_or_insert((i, e.code));
            }
        }
        assert_eq!(refused, Some((20, ErrorCode::RateLimited)));
    }

    #[test]
    fn replaced_login_closes_old_connection_and_keeps_new_one() {
        let h = hub();
        let mut old = online(&h, C, 1);
        let _new = online(&h, C, 2);
        assert!(matches!(
            old.try_recv(),
            Ok(Outbound::Close(ErrorCode::ReplacedByNewLogin))
        ));
        // The old connection's cleanup must not remove the new one.
        h.go_offline(C, 1);
        assert!(h.is_online(C));
        h.go_offline(C, 2);
        assert!(!h.is_online(C));
    }

    #[test]
    fn presence_is_pushed_to_watchers() {
        let h = hub();
        let (out, mut rx, _) = Outbox::new();
        assert!(!h.watch(7, &out, A));
        let _a = online(&h, A, 2);
        h.go_offline(A, 2);
        let mut states = vec![];
        while let Ok(Outbound::Message(SignalMessage {
            body: Some(signal_message::Body::Presence(p)),
        })) = rx.try_recv()
        {
            states.push(p.online);
        }
        assert_eq!(states, vec![true, false]);
        h.unwatch(7, A);
        assert!(h.watcher_ids(A).is_empty());
    }

    #[test]
    fn turn_refresh_needs_an_accepted_session_and_is_limited() {
        let h = hub();
        let _c = online(&h, C, 1);
        let _a = online(&h, A, 2);
        let now = Instant::now();
        h.route(C, ip(), request(1, A), now).expect("routed");
        let err = h.turn_refresh(C, &[1; 16], now).expect_err("pending");
        assert_eq!(err.code, ErrorCode::SessionUnknown);
        h.route(A, ip(), env(1, C, accept()), now).expect("accept");
        assert!(h.turn_refresh(C, &[1; 16], now).is_ok());
        assert!(h.turn_refresh(A, &[1; 16], now).is_ok());
        let err = h.turn_refresh(C, &[1; 16], now).expect_err("limited");
        assert_eq!(err.code, ErrorCode::RateLimited);
        let err = h
            .turn_refresh("34567890123", &[1; 16], now)
            .expect_err("outsider");
        assert_eq!(err.code, ErrorCode::SessionUnknown);
    }

    #[test]
    fn ip_connection_limit() {
        let h = Arc::new(hub());
        let max = h.config.limits.max_connections_per_ip;
        let guards: Vec<_> = (0..max).map(|_| h.admit(ip()).expect("slot")).collect();
        assert!(h.admit(ip()).is_none());
        assert!(h.admit(IpAddr::from([10, 0, 0, 2])).is_some());
        drop(guards);
        assert!(h.admit(ip()).is_some());
    }
}
