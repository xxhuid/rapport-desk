//! Shared server state: who is online, live sessions, presence watchers
//! (`docs/protocol.md` §4.3–§4.5).
//!
//! All state sits behind one mutex that is never held across an `.await`.
//! Messages to a connection go through its [`Outbox`]; a connection that
//! cannot keep up is told to close instead of buffering without bound.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use prost::Message as _;
use rapport_protocol::device_id::DeviceId;
use rapport_protocol::v1::{
    ConnectRequest, ErrorCode, PeerContext, PeerEnvelope, Presence, SignalMessage, peer_envelope,
    signal_message,
};
use tokio::sync::{Notify, mpsc};

use crate::auth_gate::AuthGate;
use crate::config::Config;
use crate::limits::{MemoryLimiter, RateLimit, TokenBucket};
use crate::net::limit_key;
use crate::store::Store;
use crate::turn::{self, Side};

/// Length of a session ID (`docs/protocol.md` §2.3).
pub const SESSION_ID_LEN: usize = 16;
pub type SessionId = [u8; SESSION_ID_LEN];

/// Queue depth per connection before it is considered too slow.
const OUTBOX_DEPTH: usize = 256;
/// Queued bytes per connection before it is considered too slow.
pub const OUTBOX_MAX_BYTES: usize = 1 << 20;
/// A session the agent has not answered is destroyed this long after the
/// request, whatever is sent meanwhile.
const PENDING_LIMIT: Duration = Duration::from_secs(60);
/// An accepted session the agent has not reported as authenticated
/// (`SessionEstablished`) is destroyed this long after the accept. Backstop
/// for the agent's own, shorter timeout (§4.5).
const AUTH_LIMIT: Duration = Duration::from_secs(90);
/// Until the agent reports a completed authentication, each direction of a
/// session may carry at most this many bytes. The authentication exchange
/// with its piggybacked offer and early ICE candidates needs a few KiB; the
/// cap stops an unauthenticated peer from flooding the other side's outbox
/// until it is disconnected (`docs/security.md` §6.1).
pub const PRE_AUTH_BYTES: usize = 64 * 1024;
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

impl Outbound {
    fn bytes(&self) -> usize {
        match self {
            Self::Message(m) => m.encoded_len(),
            Self::Close(_) => 0,
        }
    }
}

/// The sending half of a connection's queue, bounded by count and bytes.
#[derive(Debug, Clone)]
pub struct Outbox {
    tx: mpsc::Sender<Outbound>,
    kill: Arc<Notify>,
    queued: Arc<AtomicUsize>,
}

/// The receiving half, owned by the connection task.
#[derive(Debug)]
pub struct Inbox {
    rx: mpsc::Receiver<Outbound>,
    /// Notified when the connection fell too far behind and must close.
    pub kill: Arc<Notify>,
    queued: Arc<AtomicUsize>,
}

impl Outbox {
    pub fn new() -> (Self, Inbox) {
        let (tx, rx) = mpsc::channel(OUTBOX_DEPTH);
        let kill = Arc::new(Notify::new());
        let queued = Arc::new(AtomicUsize::new(0));
        (
            Self {
                tx,
                kill: Arc::clone(&kill),
                queued: Arc::clone(&queued),
            },
            Inbox { rx, kill, queued },
        )
    }

    /// Queues `item`. If the queue is full (by count or bytes) or gone, asks
    /// the connection to close and returns `false`.
    pub fn send(&self, item: Outbound) -> bool {
        let size = item.bytes();
        let before = self.queued.fetch_add(size, Ordering::AcqRel);
        if before.saturating_add(size) > OUTBOX_MAX_BYTES || self.tx.try_send(item).is_err() {
            self.queued.fetch_sub(size, Ordering::AcqRel);
            self.kill.notify_one();
            return false;
        }
        true
    }
}

impl Inbox {
    pub async fn recv(&mut self) -> Option<Outbound> {
        let item = self.rx.recv().await?;
        self.queued.fetch_sub(item.bytes(), Ordering::AcqRel);
        Some(item)
    }

    #[cfg(test)]
    pub fn try_recv(&mut self) -> Result<Outbound, mpsc::error::TryRecvError> {
        let item = self.rx.try_recv()?;
        self.queued.fetch_sub(item.bytes(), Ordering::AcqRel);
        Ok(item)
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
    /// English, for the server log. Sent to the client only for errors in
    /// the client's own input (see `conn::error_message`).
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
    accepted_at: Option<Instant>,
    /// Bytes forwarded before authentication: [from controller, from agent].
    pre_auth_bytes: [usize; 2],
    /// The agent reported a completed authentication (`SessionEstablished`).
    established: bool,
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

    fn pair(&self) -> (String, String) {
        (self.controller.clone(), self.agent.clone())
    }
}

#[derive(Debug)]
struct OnlineEntry {
    conn_id: u64,
    out: Outbox,
}

#[derive(Debug)]
struct Watcher {
    out: Outbox,
    /// The 24-hour permission (§4.4) runs out at this time.
    until: Instant,
}

#[derive(Debug, Default)]
struct State {
    online: HashMap<String, OnlineEntry>,
    sessions: HashMap<SessionId, Session>,
    /// target device → watching connections.
    watchers: HashMap<String, HashMap<u64, Watcher>>,
    /// Sessions per device, either side.
    per_device: HashMap<String, usize>,
    /// Unanswered sessions per target (agent).
    pending_per_target: HashMap<String, usize>,
    /// Unanswered sessions per (controller, agent).
    pending_per_pair: HashMap<(String, String), usize>,
    /// Failed logins as the server sees them (task 2.8, second gate).
    auth: AuthGate,
}

fn bump<K: Eq + Hash + Clone>(map: &mut HashMap<K, usize>, key: &K, up: bool) {
    if up {
        *map.entry(key.clone()).or_insert(0) += 1;
    } else if let Some(n) = map.get_mut(key) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            map.remove(key);
        }
    }
}

impl State {
    fn count(&self, device: &str) -> usize {
        self.per_device.get(device).copied().unwrap_or(0)
    }

    fn tally_pending(&mut self, pair: &(String, String), up: bool) {
        bump(&mut self.pending_per_target, &pair.1, up);
        bump(&mut self.pending_per_pair, pair, up);
    }

    fn insert_session(&mut self, id: SessionId, s: Session) {
        bump(&mut self.per_device, &s.controller, true);
        bump(&mut self.per_device, &s.agent, true);
        if s.phase == Phase::Pending {
            self.tally_pending(&s.pair(), true);
        }
        self.sessions.insert(id, s);
    }

    fn remove_session(&mut self, id: &SessionId, now: Instant) {
        if let Some(s) = self.sessions.remove(id) {
            // Accepted but never reported as authenticated: a failed login
            // (`docs/security.md` §4.4). Rejected or unanswered requests
            // are not: no authentication was started.
            if s.phase == Phase::Accepted && !s.established {
                let locked = self.auth.failed(&s.controller, &s.agent, now);
                if let Some(d) = locked.pair {
                    tracing::warn!(
                        controller = %s.controller,
                        target = %s.agent,
                        "login lockout for this pair: {} s",
                        d.as_secs()
                    );
                }
                if let Some(d) = locked.target {
                    tracing::warn!(
                        target = %s.agent,
                        "too many failed logins: only known controllers for {} s",
                        d.as_secs()
                    );
                }
            }
            bump(&mut self.per_device, &s.controller, false);
            bump(&mut self.per_device, &s.agent, false);
            if s.phase == Phase::Pending {
                self.tally_pending(&s.pair(), false);
            }
        }
    }
}

/// What [`Hub::route`] did beyond forwarding.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Routed {
    /// The agent accepted: hand out TURN credentials.
    pub accepted: Option<(String, String, SessionId)>,
    /// The agent reported a completed authentication: record the pair
    /// (controller, agent) for the presence rule (§4.4).
    pub established: Option<(String, String)>,
}

pub struct Hub {
    pub config: Arc<Config>,
    pub store: Arc<dyn Store>,
    state: Mutex<State>,
    ip_connections: Mutex<HashMap<IpAddr, u32>>,
    new_connection_limit: Box<dyn RateLimit<IpAddr>>,
    pub register_limit: Box<dyn RateLimit<IpAddr>>,
    connect_ip_limit: Box<dyn RateLimit<IpAddr>>,
    connect_target_limit: Box<dyn RateLimit<String>>,
    next_conn_id: AtomicU64,
}

impl Hub {
    pub fn new(config: Arc<Config>, store: Arc<dyn Store>) -> Self {
        let l = &config.limits;
        let minute = Duration::from_secs(60);
        let auth = AuthGate::new(l);
        Self {
            new_connection_limit: Box::new(MemoryLimiter::per(
                l.new_connections_per_ip_per_min,
                minute,
            )),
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
            state: Mutex::new(State {
                auth,
                ..State::default()
            }),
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

    /// Counts a new connection from `ip` (keyed by [`limit_key`]). Refused
    /// when the IP has too many open connections or opened too many in the
    /// last minute. The guard releases the slot when dropped.
    pub fn admit(self: &Arc<Self>, ip: IpAddr, now: Instant) -> Result<IpGuard, &'static str> {
        let key = limit_key(ip);
        let mut map = self
            .ip_connections
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let n = map.entry(key).or_insert(0);
        if *n >= self.config.limits.max_connections_per_ip {
            return Err("too many open connections");
        }
        if self.new_connection_limit.check(&key, now).is_err() {
            if *n == 0 {
                map.remove(&key);
            }
            return Err("too many new connections");
        }
        *n += 1;
        Ok(IpGuard {
            hub: Arc::clone(self),
            ip: key,
        })
    }

    /// Marks `device` online on connection `conn_id`. An older connection of
    /// the same device is told `REPLACED_BY_NEW_LOGIN` and closed (§4.2).
    pub fn go_online(&self, device: &str, conn_id: u64, out: Outbox, now: Instant) {
        let mut st = self.lock();
        if let Some(old) = st
            .online
            .insert(device.to_owned(), OnlineEntry { conn_id, out })
        {
            old.out.send(Outbound::Close(ErrorCode::ReplacedByNewLogin));
        }
        notify_presence(&st, device, true, now);
    }

    /// Removes `device` only if it is still registered by this connection,
    /// so a reconnect that already replaced it is not undone (§4.2).
    pub fn go_offline(&self, device: &str, conn_id: u64, now: Instant) {
        let mut st = self.lock();
        if st.online.get(device).is_some_and(|e| e.conn_id == conn_id) {
            st.online.remove(device);
            notify_presence(&st, device, false, now);
        }
    }

    pub fn is_online(&self, device: &str) -> bool {
        self.lock().online.contains_key(device)
    }

    /// Adds a presence watcher that lapses at `until`, and returns the
    /// target's current state.
    pub fn watch(&self, conn_id: u64, out: &Outbox, target: &str, until: Instant) -> bool {
        let mut st = self.lock();
        st.watchers.entry(target.to_owned()).or_default().insert(
            conn_id,
            Watcher {
                out: out.clone(),
                until,
            },
        );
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

    /// Counts a `ConnectRequest` against its source IP (keyed by
    /// [`limit_key`]). Every attempt counts, including ones to offline or
    /// unknown IDs (anti-scanning). The connection calls this before
    /// anything else for a request, so a refused one costs no database
    /// lookup and does not use up the target's quota.
    pub fn check_connect_source(&self, ip: IpAddr, now: Instant) -> Result<(), u32> {
        self.connect_ip_limit.check(&limit_key(ip), now)
    }

    /// Forwards a `PeerEnvelope` from `me` (§4.5). For a `ConnectRequest`
    /// the caller has passed [`Hub::check_connect_source`] first. `from_device_id` is
    /// overwritten and a client-supplied `peer_context` dropped. `known`:
    /// `me` completed a session with the target in the last 24 hours, which
    /// exempts a `ConnectRequest` from the per-target limits (`docs/security.md`
    /// §6.1).
    pub fn route(
        &self,
        me: &str,
        me_ip: IpAddr,
        mut env: PeerEnvelope,
        known: bool,
        now: Instant,
    ) -> Result<Routed, Reject> {
        let session_id: SessionId = env
            .session_id
            .as_slice()
            .try_into()
            .map_err(|_| Reject::fatal(ErrorCode::MalformedMessage, "session_id length"))?;
        let to = canonical_device_id(&env.to_device_id)
            .ok_or_else(|| Reject::fatal(ErrorCode::MalformedMessage, "to_device_id"))?;
        // No body: absent, or a branch newer than this server (prost
        // decodes an unknown oneof branch as `None`). Ignored, not fatal
        // (§3.4); it cannot be forwarded because its bytes are gone.
        let Some(body) = env.body.as_ref() else {
            tracing::debug!(device = me, "peer envelope without a known body ignored");
            return Ok(Routed::default());
        };
        env.from_device_id = me.to_owned();
        env.peer_context = None;
        // Piggybacked sealed messages belong after the last authentication
        // message (§4.5, `PeerEnvelope.piggyback_sealed`) or with `Sealed`.
        // On anything else they are dropped, so e.g. a Hangup, which is
        // exempt from the pre-auth budget and forwarded in every phase,
        // cannot carry a payload past it.
        if !matches!(
            body,
            peer_envelope::Body::OpaqueKe1(_)
                | peer_envelope::Body::OpaqueKe2(_)
                | peer_envelope::Body::OpaqueKe3(_)
                | peer_envelope::Body::Spake2Msg(_)
                | peer_envelope::Body::Spake2Confirm(_)
                | peer_envelope::Body::DeviceAuth1(_)
                | peer_envelope::Body::DeviceAuth2(_)
                | peer_envelope::Body::DeviceAuth3(_)
                | peer_envelope::Body::Sealed(_)
        ) {
            env.piggyback_sealed.clear();
        }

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
                .open_session(me, me_ip, &to, session_id, env, known, now)
                .map(|()| Routed::default());
        }

        let mut guard = self.lock();
        let st = &mut *guard;
        let unknown =
            || Reject::new(ErrorCode::SessionUnknown, "no such session").session(&session_id);
        let session = st.sessions.get_mut(&session_id).ok_or_else(unknown)?;
        if session.other(me) != Some(to.as_str()) {
            return Err(unknown());
        }
        let out_of_place =
            || Reject::new(ErrorCode::UnexpectedMessage, "out of place").session(&session_id);
        let mut routed = Routed::default();
        let from_agent = me == session.agent;
        if !session.established
            && !matches!(
                body,
                peer_envelope::Body::Hangup(_) | peer_envelope::Body::SessionEstablished(_)
            )
        {
            let used = &mut session.pre_auth_bytes[usize::from(from_agent)];
            let size = env.encoded_len();
            if used.saturating_add(size) > PRE_AUTH_BYTES {
                return Err(Reject::new(ErrorCode::RateLimited, "pre-auth byte budget")
                    .session(&session_id));
            }
            *used += size;
        }
        match (body, session.phase) {
            // Before the agent answers, only the answer or a hangup is valid:
            // nothing can be pushed at the agent through an open request.
            (
                peer_envelope::Body::ConnectAccept(_) | peer_envelope::Body::ConnectReject(_),
                Phase::Pending,
            ) if from_agent && session.closing_at.is_none() => {
                if matches!(body, peer_envelope::Body::ConnectAccept(_)) {
                    let pair = session.pair();
                    session.phase = Phase::Accepted;
                    session.accepted_at = Some(now);
                    routed.accepted = Some((pair.0.clone(), pair.1.clone(), session_id));
                    st.tally_pending(&pair, false);
                } else {
                    // Stays pending (and counted) until it is removed.
                    session.closing_at = Some(now + CLOSING_GRACE);
                }
            }
            (peer_envelope::Body::Hangup(_), _) => {
                session.closing_at.get_or_insert(now + CLOSING_GRACE);
            }
            (peer_envelope::Body::SessionEstablished(_), Phase::Accepted)
                if from_agent && !session.established && session.closing_at.is_none() =>
            {
                session.established = true;
                let pair = session.pair();
                st.auth.succeeded(&pair.0, &pair.1);
                routed.established = Some(pair);
                // For the server only; not forwarded.
                return Ok(routed);
            }
            (
                peer_envelope::Body::ConnectAccept(_)
                | peer_envelope::Body::ConnectReject(_)
                | peer_envelope::Body::SessionEstablished(_),
                _,
            )
            | (_, Phase::Pending) => return Err(out_of_place()),
            _ => {}
        }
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

    #[allow(clippy::too_many_arguments)]
    fn open_session(
        &self,
        me: &str,
        me_ip: IpAddr,
        to: &str,
        session_id: SessionId,
        mut env: PeerEnvelope,
        known: bool,
        now: Instant,
    ) -> Result<(), Reject> {
        if me == to {
            return Err(Reject::new(ErrorCode::UnexpectedMessage, "connect to self"));
        }
        let limited = |s: u32, why: &'static str| {
            Reject::new(ErrorCode::RateLimited, why)
                .retry(s)
                .session(&session_id)
        };
        // The target quota protects it from strangers; a controller that
        // completed a session with it in the last 24 hours is exempt, so
        // strangers cannot lock the owner out.
        if !known {
            self.connect_target_limit
                .check(&to.to_owned(), now)
                .map_err(|s| limited(s, "connect request rate (target)"))?;
        }

        let mut st = self.lock();
        // The second gate (task 2.8): checked again under the lock, the
        // pair also before the database query (`check_auth_pair`).
        st.auth
            .check_pair(me, to, now)
            .map_err(|s| limited(s, "failed logins (pair)"))?;
        st.auth
            .check_target(to, known, now)
            .map_err(|s| limited(s, "failed logins (target)"))?;
        if st.sessions.contains_key(&session_id) {
            return Err(
                Reject::new(ErrorCode::UnexpectedMessage, "session_id in use").session(&session_id),
            );
        }
        // Offline first: an unknown target and an offline one look the same
        // (§10, code 31), whatever sessions it still has.
        if !st.online.contains_key(to) {
            return Err(Reject::new(ErrorCode::PeerOffline, "peer offline").session(&session_id));
        }
        let l = &self.config.limits;
        let pair = (me.to_owned(), to.to_owned());
        if st.count(me) >= l.max_sessions_per_device || st.count(to) >= l.max_sessions_per_device {
            return Err(limited(60, "too many sessions"));
        }
        if st.pending_per_pair.get(&pair).copied().unwrap_or(0) >= l.max_pending_per_pair {
            return Err(limited(60, "too many pending sessions (pair)"));
        }
        if !known && st.pending_per_target.get(to).copied().unwrap_or(0) >= l.max_pending_per_target
        {
            return Err(limited(60, "too many pending sessions (target)"));
        }
        env.peer_context = Some(PeerContext {
            controller_device_id: me.to_owned(),
            controller_ip: me_ip.to_string(),
            controller_country: String::new(),
        });
        let delivered = st.online.get(to).is_some_and(|target| {
            target.out.send(Outbound::Message(SignalMessage {
                body: Some(signal_message::Body::Peer(env)),
            }))
        });
        if !delivered {
            return Err(Reject::new(ErrorCode::PeerOffline, "peer offline").session(&session_id));
        }
        st.insert_session(
            session_id,
            Session {
                controller: pair.0,
                agent: pair.1,
                phase: Phase::Pending,
                created: now,
                accepted_at: None,
                pre_auth_bytes: [0, 0],
                established: false,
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

    /// `TurnRefresh` from either party (§6.5): returns the two parties to
    /// re-issue for.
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

    /// The second gate's pair lock (task 2.8), checked before the database
    /// query that decides whether the pair is known (§6.1 order).
    pub fn check_auth_pair(&self, controller: &str, target: &str, now: Instant) -> Result<(), u32> {
        self.lock().auth.check_pair(controller, target, now)
    }

    /// Ends sessions per §4.5, drops lapsed watches and forgets idle
    /// rate-limit state.
    pub fn sweep(&self, now: Instant) {
        {
            let mut guard = self.lock();
            let st = &mut *guard;
            let online = &st.online;
            let ended: Vec<SessionId> = st
                .sessions
                .iter_mut()
                .filter_map(|(id, s)| (!keep(s, online, now)).then_some(*id))
                .collect();
            for id in &ended {
                st.remove_session(id, now);
            }
            st.auth.prune(now);
            st.watchers.retain(|_, w| {
                w.retain(|_, watcher| watcher.until > now);
                !w.is_empty()
            });
        }
        self.new_connection_limit.prune(now);
        self.register_limit.prune(now);
        self.connect_ip_limit.prune(now);
        self.connect_target_limit.prune(now);
    }

    #[cfg(test)]
    pub fn session_count(&self) -> usize {
        self.lock().sessions.len()
    }
}

/// Whether a session lives on (§4.5); updates its offline clocks.
fn keep(s: &mut Session, online: &HashMap<String, OnlineEntry>, now: Instant) -> bool {
    if s.closing_at.is_some_and(|t| now >= t) {
        return false;
    }
    match s.phase {
        Phase::Pending => now.saturating_duration_since(s.created) < PENDING_LIMIT,
        Phase::Accepted => {
            if now.saturating_duration_since(s.created) >= MAX_SESSION_AGE {
                return false;
            }
            if !s.established
                && s.accepted_at
                    .is_some_and(|t| now.saturating_duration_since(t) >= AUTH_LIMIT)
            {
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

fn notify_presence(st: &State, device: &str, online: bool, now: Instant) {
    if let Some(watchers) = st.watchers.get(device) {
        for w in watchers.values().filter(|w| w.until > now) {
            w.out.send(Outbound::Message(SignalMessage {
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
    use rapport_protocol::v1::{ConnectAccept, ConnectReject, Hangup, Sealed, SessionEstablished};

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

    fn online(h: &Hub, device: &str, conn: u64) -> Inbox {
        let (out, rx) = Outbox::new();
        h.go_online(device, conn, out, Instant::now());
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

    fn hangup() -> peer_envelope::Body {
        peer_envelope::Body::Hangup(Hangup::default())
    }

    fn established() -> peer_envelope::Body {
        peer_envelope::Body::SessionEstablished(SessionEstablished {})
    }

    fn sealed() -> peer_envelope::Body {
        peer_envelope::Body::Sealed(Sealed {
            seq: 0,
            ciphertext: vec![1, 2, 3],
        })
    }

    fn peer(rx: &mut Inbox) -> PeerEnvelope {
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
        h.route(C, ip(), request(1, A), false, now).expect("routed");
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
        h.route(C, ip(), request(1, A), false, now).expect("routed");
        peer(&mut a);
        // A third device cannot inject into the session.
        let x = "34567890123";
        let err = h
            .route(x, ip(), env(1, A, sealed()), false, now)
            .expect_err("rejected");
        assert_eq!(err.code, ErrorCode::SessionUnknown);
        // Unknown session.
        let err = h
            .route(C, ip(), env(9, A, sealed()), false, now)
            .expect_err("rejected");
        assert_eq!(err.code, ErrorCode::SessionUnknown);
        // Only A may answer.
        let err = h
            .route(C, ip(), env(1, A, accept()), false, now)
            .expect_err("rejected");
        assert_eq!(err.code, ErrorCode::UnexpectedMessage);
        let err = h
            .route(A, ip(), env(1, C, accept()), false, now)
            .map(|r| r.accepted.is_some());
        assert_eq!(err, Ok(true));
        // A second accept is out of place.
        let err = h
            .route(A, ip(), env(1, C, accept()), false, now)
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
        assert!(h.route(C, ip(), bad, false, now).expect_err("bad").fatal);
        let mut bad = request(1, A);
        bad.to_device_id = "123 4567 8903".into();
        assert!(h.route(C, ip(), bad, false, now).expect_err("bad").fatal);
        let mut bad = request(1, A);
        bad.body = Some(peer_envelope::Body::ConnectRequest(vec![0xff, 0xff]));
        assert!(h.route(C, ip(), bad, false, now).expect_err("bad").fatal);
        // target_device_id inside must match the envelope.
        let mut bad = request(1, A);
        bad.to_device_id = "34567890123".into();
        assert!(h.route(C, ip(), bad, false, now).expect_err("bad").fatal);
    }

    #[test]
    fn offline_and_unknown_targets_look_the_same() {
        let h = hub();
        let _c = online(&h, C, 1);
        let err = h
            .route(C, ip(), request(1, A), false, Instant::now())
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
        h.route(C, ip(), request(1, A), false, now).expect("first");
        let err = h
            .route(C, ip(), request(1, A), false, now)
            .expect_err("dup");
        assert_eq!(err.code, ErrorCode::UnexpectedMessage);
    }

    #[test]
    fn pending_session_expires_after_silence() {
        let h = hub();
        let _c = online(&h, C, 1);
        let _a = online(&h, A, 2);
        let t0 = Instant::now();
        h.route(C, ip(), request(1, A), false, t0).expect("routed");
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
        h.route(C, ip(), request(1, A), false, t0).expect("routed");
        h.route(A, ip(), env(1, C, accept()), false, t0)
            .expect("accept");
        h.route(A, ip(), env(1, C, established()), false, t0)
            .expect("established");
        h.sweep(t0 + Duration::from_secs(3600));
        assert_eq!(h.session_count(), 1);
        let t1 = t0 + Duration::from_secs(3600);
        h.route(
            C,
            ip(),
            env(1, A, peer_envelope::Body::Hangup(Hangup::default())),
            false,
            t1,
        )
        .expect("hangup");
        // Still forwards for the grace period.
        h.route(
            A,
            ip(),
            env(1, C, sealed()),
            false,
            t1 + Duration::from_secs(5),
        )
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
        h.route(C, ip(), request(1, A), false, t0).expect("routed");
        h.route(A, ip(), env(1, C, accept()), false, t0)
            .expect("accept");
        h.route(A, ip(), env(1, C, established()), false, t0)
            .expect("established");
        h.go_offline(C, 1, Instant::now());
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
        h.route(C, ip(), request(1, A), false, t0).expect("routed");
        h.route(A, ip(), env(1, C, accept()), false, t0)
            .expect("accept");
        h.sweep(t0 + MAX_SESSION_AGE);
        assert_eq!(h.session_count(), 0);
    }

    #[test]
    fn session_limit_per_device() {
        let h = hub();
        let _c = online(&h, C, 1);
        let mut a = online(&h, A, 2);
        let now = Instant::now();
        let max = h.config.limits.max_sessions_per_device;
        for i in 0..max {
            let sid = u8::try_from(i).expect("small");
            h.route(C, ip(), request(sid, A), false, now)
                .expect("under limit");
            h.route(A, ip(), env(sid, C, accept()), false, now)
                .expect("accept");
            peer(&mut a);
        }
        let err = h
            .route(C, ip(), request(200, A), false, now)
            .expect_err("limit");
        assert_eq!(err.code, ErrorCode::RateLimited);
        // Counters follow removals.
        h.route(C, ip(), env(0, A, hangup()), false, now)
            .expect("hangup");
        h.sweep(now + CLOSING_GRACE);
        h.route(C, ip(), request(200, A), false, now + CLOSING_GRACE)
            .expect("slot freed");
    }

    /// One login attempt from `c` to `A` in session `sid`: request,
    /// accept, then a hangup (`ok`: after `SessionEstablished`); removed by
    /// the sweep after the grace period. Returns the time after it.
    fn attempt(h: &Hub, c: &str, sid: u8, ok: bool, t: Instant) -> Result<Instant, Reject> {
        h.route(c, ip(), request(sid, A), false, t)?;
        h.route(A, ip(), env(sid, c, accept()), false, t)
            .expect("accept");
        if ok {
            h.route(A, ip(), env(sid, c, established()), false, t)
                .expect("established");
        }
        h.route(c, ip(), env(sid, A, hangup()), false, t)
            .expect("hangup");
        let after = t + CLOSING_GRACE;
        h.sweep(after);
        Ok(after)
    }

    #[test]
    fn failed_logins_lock_the_pair() {
        // Second gate (task 2.8): accepted, never established.
        let h = hub();
        let _c = online(&h, C, 1);
        let _a = online(&h, A, 2);
        let mut t = Instant::now();
        for sid in 0..5 {
            t = attempt(&h, C, sid, false, t).expect("allowed");
        }
        let e = h.route(C, ip(), request(9, A), false, t).unwrap_err();
        assert_eq!(e.code, ErrorCode::RateLimited);
        assert!(
            e.retry_after_s > 800 && e.retry_after_s <= 900,
            "{}",
            e.retry_after_s
        );
        // Checked before the database: known or not.
        assert!(h.route(C, ip(), request(9, A), true, t).is_err());
        assert!(h.check_auth_pair(C, A, t).is_err());
        // Over after 15 minutes.
        let t1 = t + Duration::from_secs(900);
        assert!(h.check_auth_pair(C, A, t1).is_ok());
    }

    #[test]
    fn rejected_and_unanswered_requests_are_not_failures() {
        let h = hub();
        let _c = online(&h, C, 1);
        let _a = online(&h, A, 2);
        let mut t = Instant::now();
        for sid in 0..6 {
            h.route(C, ip(), request(sid, A), false, t).expect("routed");
            h.route(
                A,
                ip(),
                env(
                    sid,
                    C,
                    peer_envelope::Body::ConnectReject(ConnectReject::default()),
                ),
                false,
                t,
            )
            .expect("reject");
            t += CLOSING_GRACE;
            h.sweep(t);
        }
        // Requests the agent never answers, expired by the sweep.
        for _ in 0..3 {
            for sid in 10..12 {
                h.route(C, ip(), request(sid, A), false, t).expect("routed");
            }
            t += Duration::from_secs(61);
            h.sweep(t);
        }
        assert!(h.check_auth_pair(C, A, t).is_ok());
    }

    #[test]
    fn an_established_session_clears_the_streak() {
        let h = hub();
        let _c = online(&h, C, 1);
        let _a = online(&h, A, 2);
        let mut t = Instant::now();
        for sid in 0..4 {
            t = attempt(&h, C, sid, false, t).expect("allowed");
        }
        t = attempt(&h, C, 4, true, t).expect("allowed");
        for sid in 5..9 {
            t = attempt(&h, C, sid, false, t).expect("allowed");
        }
        assert!(h.check_auth_pair(C, A, t).is_ok());
    }

    #[test]
    fn many_failures_on_a_target_let_only_known_controllers_through() {
        let h = hub_with(|l| {
            l.connect_requests_per_target_per_min = 1000;
            l.auth_fail_per_target_per_min = 3;
        });
        let _a = online(&h, A, 2);
        let t = Instant::now();
        let ids: Vec<String> = (0..4)
            .map(|i| {
                rapport_protocol::device_id::DeviceId::from_body(&format!("1{:09}", 500 + i))
                    .expect("id")
                    .as_str()
                    .to_owned()
            })
            .collect();
        let _rx: Vec<_> = ids
            .iter()
            .enumerate()
            .map(|(i, c)| online(&h, c, 100 + i as u64))
            .collect();
        for (i, c) in ids.iter().take(3).enumerate() {
            attempt(&h, c, u8::try_from(i).unwrap(), false, t).expect("allowed");
        }
        let later = t + CLOSING_GRACE;
        let e = h
            .route(&ids[3], ip(), request(20, A), false, later)
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::RateLimited);
        // A controller that completed a session in the last 24 hours.
        h.route(&ids[3], ip(), request(21, A), true, later)
            .expect("known controllers pass");
    }

    #[test]
    fn connect_requests_are_rate_limited_per_target() {
        let h = hub_with(|l| {
            l.max_sessions_per_device = 100;
            l.max_pending_per_target = 100;
        });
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
            if let Err(e) = h.route(
                c.as_str(),
                IpAddr::from([10, 0, 1, i]),
                request(i, A),
                false,
                now,
            ) {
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
        h.go_offline(C, 1, Instant::now());
        assert!(h.is_online(C));
        h.go_offline(C, 2, Instant::now());
        assert!(!h.is_online(C));
    }

    #[test]
    fn presence_is_pushed_to_watchers() {
        let h = hub();
        let (out, mut rx) = Outbox::new();
        let until = Instant::now() + Duration::from_secs(3600);
        assert!(!h.watch(7, &out, A, until));
        let _a = online(&h, A, 2);
        h.go_offline(A, 2, Instant::now());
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
        h.route(C, ip(), request(1, A), false, now).expect("routed");
        let err = h.turn_refresh(C, &[1; 16], now).expect_err("pending");
        assert_eq!(err.code, ErrorCode::SessionUnknown);
        h.route(A, ip(), env(1, C, accept()), false, now)
            .expect("accept");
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
        let now = Instant::now();
        let guards: Vec<_> = (0..max)
            .map(|_| h.admit(ip(), now).expect("slot"))
            .collect();
        assert!(h.admit(ip(), now).is_err());
        assert!(h.admit(IpAddr::from([10, 0, 0, 2]), now).is_ok());
        drop(guards);
        assert!(h.admit(ip(), now).is_ok());
    }

    #[test]
    fn pending_session_accepts_only_an_answer_or_hangup() {
        let h = hub();
        let _c = online(&h, C, 1);
        let mut a = online(&h, A, 2);
        let t0 = Instant::now();
        h.route(C, ip(), request(1, A), false, t0).expect("routed");
        peer(&mut a);
        // The controller cannot push anything at the agent before it answers,
        // and doing so does not keep the request alive.
        for t in [10, 30, 50] {
            let err = h
                .route(
                    C,
                    ip(),
                    env(1, A, sealed()),
                    false,
                    t0 + Duration::from_secs(t),
                )
                .expect_err("out of place");
            assert_eq!(err.code, ErrorCode::UnexpectedMessage);
        }
        assert!(a.try_recv().is_err(), "nothing forwarded");
        h.sweep(t0 + Duration::from_secs(60));
        assert_eq!(h.session_count(), 0);
    }

    #[test]
    fn rejected_session_closes() {
        let h = hub();
        let _c = online(&h, C, 1);
        let _a = online(&h, A, 2);
        let t0 = Instant::now();
        h.route(C, ip(), request(1, A), false, t0).expect("routed");
        let reject = peer_envelope::Body::ConnectReject(ConnectReject::default());
        h.route(A, ip(), env(1, C, reject), false, t0)
            .expect("reject");
        // No accept after a reject, and no TURN for it.
        let err = h
            .route(A, ip(), env(1, C, accept()), false, t0)
            .expect_err("closed");
        assert_eq!(err.code, ErrorCode::UnexpectedMessage);
        assert!(h.turn_refresh(C, &[1; 16], t0).is_err());
        h.sweep(t0 + CLOSING_GRACE);
        assert_eq!(h.session_count(), 0);
    }

    #[test]
    fn pending_quota_per_pair_and_per_target() {
        let h = hub_with(|l| l.connect_requests_per_target_per_min = 100);
        let _c = online(&h, C, 1);
        let _a = online(&h, A, 2);
        let now = Instant::now();
        h.route(C, ip(), request(1, A), false, now).expect("1st");
        h.route(C, ip(), request(2, A), false, now).expect("2nd");
        let err = h
            .route(C, ip(), request(3, A), false, now)
            .expect_err("pair cap");
        assert_eq!(err.code, ErrorCode::RateLimited);

        // Strangers fill the target's pending quota (8, two already used).
        let mut rx = vec![];
        for i in 0..3u32 {
            let x = DeviceId::from_body(&format!("5{:09}", i)).expect("id");
            rx.push(online(&h, x.as_str(), 10 + u64::from(i)));
            for j in 0..2u8 {
                let sid = 10 + u8::try_from(i).expect("small") * 2 + j;
                h.route(x.as_str(), ip(), request(sid, A), false, now)
                    .expect("under target cap");
            }
        }
        let y = DeviceId::from_body("6000000000").expect("id");
        let _y = online(&h, y.as_str(), 30);
        let err = h
            .route(y.as_str(), ip(), request(40, A), false, now)
            .expect_err("target cap");
        assert_eq!(err.code, ErrorCode::RateLimited);
        // A controller that completed a session recently is not held back.
        let o = DeviceId::from_body("7000000000").expect("id");
        let _o = online(&h, o.as_str(), 31);
        h.route(o.as_str(), ip(), request(41, A), true, now)
            .expect("known controller");
    }

    #[test]
    fn known_controller_skips_the_target_rate() {
        let h = hub_with(|l| l.connect_requests_per_target_per_min = 1);
        let _c = online(&h, C, 1);
        let mut a = online(&h, A, 2);
        let now = Instant::now();
        let x = "34567890123";
        let _x = online(&h, x, 3);
        h.route(x, ip(), request(1, A), false, now).expect("first");
        let err = h
            .route(x, ip(), request(2, A), false, now)
            .expect_err("rate");
        assert_eq!(err.code, ErrorCode::RateLimited);
        h.route(C, ip(), request(3, A), true, now)
            .expect("owner gets through");
        peer(&mut a);
    }

    #[test]
    fn session_established_only_from_agent_after_accept() {
        let h = hub();
        let mut c = online(&h, C, 1);
        let _a = online(&h, A, 2);
        let now = Instant::now();
        h.route(C, ip(), request(1, A), false, now).expect("routed");
        // Not before the accept.
        let err = h
            .route(A, ip(), env(1, C, established()), false, now)
            .expect_err("pending");
        assert_eq!(err.code, ErrorCode::UnexpectedMessage);
        let r = h
            .route(A, ip(), env(1, C, accept()), false, now)
            .expect("accept");
        assert!(r.accepted.is_some());
        assert_eq!(r.established, None, "accept alone is not authentication");
        peer(&mut c);
        // Not from the controller.
        let err = h
            .route(C, ip(), env(1, A, established()), false, now)
            .expect_err("controller");
        assert_eq!(err.code, ErrorCode::UnexpectedMessage);
        let r = h
            .route(A, ip(), env(1, C, established()), false, now)
            .expect("established");
        assert_eq!(r.established, Some((C.to_owned(), A.to_owned())));
        assert!(c.try_recv().is_err(), "not forwarded");
        // Once only.
        let err = h
            .route(A, ip(), env(1, C, established()), false, now)
            .expect_err("twice");
        assert_eq!(err.code, ErrorCode::UnexpectedMessage);
    }

    #[test]
    fn outbox_is_bounded_by_bytes() {
        let (out, mut rx) = Outbox::new();
        let big = SignalMessage {
            body: Some(signal_message::Body::Peer(PeerEnvelope {
                session_id: vec![0; 16],
                body: Some(peer_envelope::Body::OpaqueKe1(vec![7; 60 * 1024])),
                ..Default::default()
            })),
        };
        let mut sent = 0;
        while out.send(Outbound::Message(big.clone())) {
            sent += 1;
            assert!(sent < OUTBOX_DEPTH, "byte limit never hit");
        }
        assert_eq!(sent, OUTBOX_MAX_BYTES / big.encoded_len());
        // The connection is told to close.
        assert!(
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .expect("rt")
                .block_on(async {
                    tokio::time::timeout(Duration::from_secs(1), rx.kill.notified())
                        .await
                        .is_ok()
                })
        );
        // Draining frees the budget.
        while rx.try_recv().is_ok() {}
        assert!(out.send(Outbound::Message(big)));
    }

    #[test]
    fn lapsed_watches_stop_receiving() {
        let h = hub();
        let (out, mut rx) = Outbox::new();
        let t0 = Instant::now();
        h.watch(7, &out, A, t0 + Duration::from_secs(10));
        h.sweep(t0 + Duration::from_secs(10));
        assert!(h.watcher_ids(A).is_empty());
        h.go_online(A, 2, Outbox::new().0, t0 + Duration::from_secs(11));
        assert!(rx.try_recv().is_err());
    }

    fn big_sealed() -> peer_envelope::Body {
        peer_envelope::Body::Sealed(Sealed {
            seq: 0,
            ciphertext: vec![9; 20 * 1024],
        })
    }

    /// C and A online with session 1 accepted.
    fn accepted(h: &Hub, now: Instant) -> (Inbox, Inbox) {
        let mut c = online(h, C, 1);
        let mut a = online(h, A, 2);
        h.route(C, ip(), request(1, A), false, now).expect("routed");
        peer(&mut a);
        h.route(A, ip(), env(1, C, accept()), false, now)
            .expect("accept");
        peer(&mut c);
        (c, a)
    }

    #[test]
    fn unauthenticated_traffic_is_capped_per_direction() {
        let h = hub();
        let now = Instant::now();
        let (_c, _a) = accepted(&h, now);
        let mut sent = 0;
        let err = loop {
            match h.route(C, ip(), env(1, A, big_sealed()), false, now) {
                Ok(_) => sent += 1,
                Err(e) => break e,
            }
            assert!(sent < 10, "budget never hit");
        };
        assert_eq!(sent, 3, "three 20 KiB frames fit in 64 KiB");
        assert_eq!(err.code, ErrorCode::RateLimited);
        assert!(!err.fatal);
        // The other direction has its own budget.
        h.route(A, ip(), env(1, C, big_sealed()), false, now)
            .expect("agent side");
        // Once authenticated, there is no cap.
        h.route(A, ip(), env(1, C, established()), false, now)
            .expect("established");
        for _ in 0..10 {
            h.route(C, ip(), env(1, A, big_sealed()), false, now)
                .expect("after auth");
        }
    }

    #[test]
    fn hangup_gets_through_an_exhausted_budget() {
        let h = hub();
        let now = Instant::now();
        let (_c, mut a) = accepted(&h, now);
        while h
            .route(C, ip(), env(1, A, big_sealed()), false, now)
            .is_ok()
        {}
        while a.try_recv().is_ok() {}
        h.route(C, ip(), env(1, A, hangup()), false, now)
            .expect("hangup");
        assert!(matches!(
            peer(&mut a).body,
            Some(peer_envelope::Body::Hangup(_))
        ));
    }

    #[test]
    fn unauthenticated_accepted_session_is_dropped() {
        let h = hub();
        let t0 = Instant::now();
        let (_c, _a) = accepted(&h, t0);
        h.sweep(t0 + AUTH_LIMIT - Duration::from_secs(1));
        assert_eq!(h.session_count(), 1);
        h.sweep(t0 + AUTH_LIMIT);
        assert_eq!(h.session_count(), 0);

        // An authenticated one stays.
        h.route(C, ip(), request(2, A), false, t0).expect("routed");
        h.route(A, ip(), env(2, C, accept()), false, t0)
            .expect("accept");
        h.route(A, ip(), env(2, C, established()), false, t0)
            .expect("established");
        h.sweep(t0 + AUTH_LIMIT * 10);
        assert_eq!(h.session_count(), 1);
    }

    #[test]
    fn envelope_without_known_body_is_ignored() {
        let h = hub();
        let now = Instant::now();
        let (_c, mut a) = accepted(&h, now);
        let mut e = env(1, A, sealed());
        e.body = None;
        assert_eq!(h.route(C, ip(), e, false, now), Ok(Routed::default()));
        assert!(a.try_recv().is_err(), "nothing forwarded");
    }

    #[test]
    fn connect_source_limit_is_separate_from_routing() {
        let h = hub_with(|l| l.connect_requests_per_ip_per_min = 1);
        let now = Instant::now();
        assert!(h.check_connect_source(ip(), now).is_ok());
        assert!(h.check_connect_source(ip(), now).is_err());
        // Same IPv6 /64, different address: same bucket.
        let v6 = |s: &str| s.parse::<IpAddr>().expect("ip");
        assert!(h.check_connect_source(v6("2001:db8::1"), now).is_ok());
        assert!(h.check_connect_source(v6("2001:db8::2"), now).is_err());
    }

    fn with_piggyback(mut e: PeerEnvelope) -> PeerEnvelope {
        e.piggyback_sealed = vec![
            Sealed {
                seq: 1,
                ciphertext: vec![5; 60 * 1024],
            };
            1
        ];
        e
    }

    #[test]
    fn piggyback_is_stripped_outside_auth_and_sealed() {
        let h = hub();
        let now = Instant::now();
        let mut c = online(&h, C, 1);
        let mut a = online(&h, A, 2);
        // Pending: a Hangup cannot smuggle a payload to the agent.
        h.route(C, ip(), with_piggyback(request(1, A)), false, now)
            .expect("routed");
        assert!(peer(&mut a).piggyback_sealed.is_empty());
        h.route(C, ip(), with_piggyback(env(1, A, hangup())), false, now)
            .expect("hangup");
        assert!(peer(&mut a).piggyback_sealed.is_empty());

        // Accepted, budget used up: same for a Hangup.
        h.route(C, ip(), request(2, A), false, now).expect("routed");
        peer(&mut a);
        h.route(A, ip(), with_piggyback(env(2, C, accept())), false, now)
            .expect("accept");
        assert!(peer(&mut c).piggyback_sealed.is_empty());
        while h
            .route(C, ip(), env(2, A, big_sealed()), false, now)
            .is_ok()
        {}
        while a.try_recv().is_ok() {}
        h.route(C, ip(), with_piggyback(env(2, A, hangup())), false, now)
            .expect("hangup");
        let got = peer(&mut a);
        assert!(matches!(got.body, Some(peer_envelope::Body::Hangup(_))));
        assert!(got.piggyback_sealed.is_empty());
    }

    #[test]
    fn piggyback_on_auth_message_counts_against_the_budget() {
        let h = hub();
        let now = Instant::now();
        let (_c, mut a) = accepted(&h, now);
        let ke3 = |sid| env(sid, A, peer_envelope::Body::OpaqueKe3(vec![1; 64]));
        // Kept, and counted: 60 KiB fits once, not twice.
        h.route(C, ip(), with_piggyback(ke3(1)), false, now)
            .expect("first");
        assert_eq!(peer(&mut a).piggyback_sealed.len(), 1);
        let err = h
            .route(C, ip(), with_piggyback(ke3(1)), false, now)
            .expect_err("over budget");
        assert_eq!(err.code, ErrorCode::RateLimited);
    }
}
