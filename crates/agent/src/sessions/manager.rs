//! The session table (`docs/stage2-agent-design.md` §6.1, §6.5): answers
//! `ConnectRequest`s, starts one task per session, routes signaling
//! messages to it and applies the control policy once it authenticated.
//!
//! Everything here runs on the agent's main loop; the sessions run as their
//! own tasks and talk to it through [`FromSession`] / [`ToSession`].

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use prost::Message as _;
use rapport_crypto::identity::PUBLIC_KEY_LEN;
use rapport_crypto::{IdentityKey, SessionId};
use rapport_keystore::SecretStore;
use rapport_protocol::PROTOCOL_MAJOR;
use rapport_protocol::device_id::DeviceId;
use rapport_protocol::v1::AuthMethod;
use rapport_protocol::v1::{
    ConnectReject, ConnectRequest, ErrorCode, Hangup, IncomingSessionInfo, PeerEnvelope,
    TurnCredentials, VersionInfo, peer_envelope, signal_message,
};
use rapport_session::establish::{AgentEstablish, IncomingRequest};
use tokio::sync::{mpsc, oneshot};
use tokio::task::AbortHandle;

use super::hooks::{AuditSink, AuthLimiter, EndReason, note, session_hex};
use super::host::{Host, InputJob};
use super::incoming::{
    Admission, CodeState, Command, FromSession, Incoming, SessionOptions, Shared, ToSession,
};
use super::limits::{AuthKind, Caller};
use super::policy::{ActiveSession, Decision, ReplaceReason, decide};
use super::trust::{Answer, Trust, TrustNotice};
use crate::auth_store::{self, StoredSecondFactor};
use crate::controllers::{ControllerList, Outcome, RecentControllers};
use crate::router::{LocalId, Owner, Route, Router};
use crate::signal::{SendError, SignalHandle, Status};
use rapport_protocol::audit;

type Pk = [u8; PUBLIC_KEY_LEN];
/// A controller as the slot rules count it: device ID (signed login at the
/// signaling server) and key together, so knowing someone's public key
/// alone does not let one use their slots (security re-review R2-4).
type Who = (String, Pk);

/// Sessions still authenticating at the same time; more get `RATE_LIMITED`
/// (each one holds an OPAQUE state and a task).
pub const MAX_ESTABLISHING: usize = 8;
/// Of those, kept free for controllers that logged in here recently, so
/// strangers cannot fill every slot (security review M3; the signaling
/// server's exemption for them cannot be trusted alone).
pub const RESERVED_FOR_KNOWN: usize = 2;
/// Sessions still authenticating per controller key (as the signaling
/// server allows; review M1/M3).
pub const MAX_PER_CONTROLLER: usize = 2;
/// How long a successful login makes a controller "known".
const KNOWN_FOR: Duration = Duration::from_secs(24 * 3600);
const MAX_KNOWN: usize = 256;
/// Messages queued per session before the router drops them.
const SESSION_QUEUE: usize = 64;
/// How long a taken-over session gets to say goodbye.
const TAKE_OVER_WAIT: Duration = Duration::from_secs(2);
/// Sessions one local controller (IPC connection) may have open, and all
/// of them together (`docs/stage2-ipc-design.md` §6.2).
pub const MAX_LOCAL_PER_OWNER: usize = 4;
pub const MAX_LOCAL: usize = 16;

fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// What the manager is built from.
pub struct Deps {
    pub key: Arc<IdentityKey>,
    pub store: Arc<dyn SecretStore>,
    pub version: VersionInfo,
    /// `None`: this platform cannot be controlled yet; requests are refused.
    pub host: Option<Arc<Host>>,
    /// Trusted devices and the allow list (task 2.9).
    pub controllers: Arc<ControllerList>,
    pub recent: Arc<RecentControllers>,
    pub limiter: Arc<dyn AuthLimiter>,
    pub audit: Arc<dyn AuditSink>,
    pub options: SessionOptions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Establishing,
    Active,
    /// Replaced or refused; waits for the task to end.
    Ending,
}

struct Entry {
    tx: mpsc::Sender<ToSession>,
    commands: mpsc::UnboundedSender<Command>,
    abort: AbortHandle,
    device: String,
    controller_pk: Pk,
    /// For the audit log.
    peer: audit::Peer,
    phase: Phase,
    /// When it became active (UTC seconds); for the IPC status.
    active_since_s: Option<u64>,
    /// Waiting for the controller's ICE restart (design §5.3).
    recovering: bool,
}

/// A session asks the person at this computer to trust its controller
/// (`docs/stage2-trusted-devices-design.md` §3.3); the shell shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustPrompt {
    pub session: SessionId,
    /// Cleaned by the agent; from the controller, so not trusted.
    pub name: String,
    /// The signed-in device ID at the signaling server.
    pub device_id: String,
    /// The first 8 bytes of the controller key, hex.
    pub short_key: String,
}

pub struct Manager {
    deps: Deps,
    signal: SignalHandle,
    router: Router,
    sessions: HashMap<SessionId, Entry>,
    shared: Arc<Shared>,
    /// Controllers that logged in successfully, and when.
    known: HashMap<Who, Instant>,
    from_tx: mpsc::Sender<FromSession>,
    from_rx: mpsc::Receiver<FromSession>,
    /// The open trust prompt; one at a time.
    prompt: Option<TrustPrompt>,
    /// Whether a shell can show prompts (false: every request is
    /// answered `UNAVAILABLE`).
    prompts: bool,
    notices: Vec<TrustNotice>,
}

impl Manager {
    pub fn new(deps: Deps, signal: SignalHandle) -> Self {
        let (from_tx, from_rx) = mpsc::channel(SESSION_QUEUE);
        Self {
            deps,
            signal,
            router: Router::default(),
            sessions: HashMap::new(),
            shared: Arc::new(Shared::default()),
            known: HashMap::new(),
            from_tx,
            from_rx,
            prompt: None,
            prompts: false,
            notices: Vec::new(),
        }
    }

    pub fn controllers(&self) -> Arc<ControllerList> {
        self.deps.controllers.clone()
    }

    /// A shell that can show trust prompts is attached.
    pub fn enable_prompts(&mut self) {
        self.prompts = true;
    }

    /// The trust prompt to show, if any.
    pub fn trust_prompt(&self) -> Option<&TrustPrompt> {
        self.prompt.as_ref()
    }

    /// The person at this computer answered the prompt for `session`.
    pub fn answer_trust(&mut self, session: &SessionId, allow: bool) {
        if self.prompt.as_ref().is_some_and(|p| p.session == *session) {
            self.prompt = None;
            if let Some(e) = self.sessions.get(session) {
                let answer = if allow { Answer::Allow } else { Answer::Deny };
                let _ = e.commands.send(Command::TrustAnswer(answer));
            }
        }
    }

    /// Tray notices from sessions since the last call.
    pub fn take_notices(&mut self) -> Vec<TrustNotice> {
        std::mem::take(&mut self.notices)
    }

    /// The next message from a session (for the main loop's `select!`).
    pub async fn next(&mut self) -> Option<FromSession> {
        self.from_rx.recv().await
    }

    /// Routes an envelope from the signaling server. One for a session the
    /// local controller started is handed back for the IPC.
    pub fn on_envelope(&mut self, env: PeerEnvelope) -> Option<(LocalId, PeerEnvelope)> {
        match self.router.route(env) {
            Route::NewIncoming(env) => self.on_request(env),
            Route::Incoming(env) => {
                let Ok(id) = SessionId::from_bytes(&env.session_id) else {
                    return None;
                };
                if let Some(e) = self.sessions.get(&id)
                    && e.tx.try_send(ToSession::Envelope(env)).is_err()
                {
                    tracing::debug!("session {id:?} is not keeping up; message dropped");
                }
            }
            Route::Local(owner, env) => return Some((owner, env)),
            Route::Drop(why) => tracing::debug!("dropped envelope: {why}"),
        }
        None
    }

    /// TURN credentials; those for a local session are handed back.
    pub fn on_turn(&mut self, t: TurnCredentials) -> Option<(LocalId, TurnCredentials)> {
        match self.router.owner(&t.session_id) {
            Some(Owner::Incoming) => {
                if let Ok(id) = SessionId::from_bytes(&t.session_id)
                    && let Some(e) = self.sessions.get(&id)
                {
                    let _ = e.tx.try_send(ToSession::Turn(t));
                }
                None
            }
            Some(Owner::Local(owner)) => Some((owner, t)),
            None => None,
        }
    }

    /// The local controller that started session `session_id`, if any.
    pub fn local_owner(&self, session_id: &[u8]) -> Option<LocalId> {
        self.router.local(session_id).map(|(owner, ..)| owner)
    }

    /// A new session for local controller `owner` to `target` (IPC
    /// `OpenLocalSession`); returns its ID, chosen here so the controller
    /// cannot pick one that collides with another session.
    pub fn open_local(&mut self, owner: LocalId, target: &str) -> Result<SessionId, ErrorCode> {
        let (mine, all) = self.router.local_counts(owner);
        if mine >= MAX_LOCAL_PER_OWNER || all >= MAX_LOCAL {
            return Err(ErrorCode::RateLimited);
        }
        // A collision of 128 random bits does not happen; retrying keeps
        // the code simple anyway.
        for _ in 0..3 {
            let id = SessionId::random().map_err(|_| ErrorCode::Internal)?;
            if self.router.add_local(id.as_bytes(), owner, target).is_ok() {
                return Ok(id);
            }
        }
        Err(ErrorCode::Internal)
    }

    /// Ends local session `session_id` if `owner` started it.
    pub fn close_local(&mut self, owner: LocalId, session_id: &[u8]) -> bool {
        if self.local_owner(session_id) != Some(owner) {
            return false;
        }
        self.router.remove_local(session_id);
        true
    }

    /// A local controller went away: forget its sessions.
    pub fn drop_local_owner(&mut self, owner: LocalId) {
        self.router.remove_local_owner(owner);
    }

    /// Sends an envelope for a local session (IPC `peer_out`, already
    /// checked by [`rapport_ipc::message::check_peer_out`]). The session
    /// must belong to `owner` and go to its target. Its first message is
    /// its one `ConnectRequest`, which must name the same target: the
    /// signaling server closes the whole device connection on a malformed
    /// one (IPC security review M1), so it is checked here first.
    pub fn send_local(&mut self, owner: LocalId, env: PeerEnvelope) -> Result<(), ErrorCode> {
        let Some((o, target, requested)) = self.router.local(&env.session_id) else {
            return Err(ErrorCode::SessionUnknown);
        };
        if o != owner {
            return Err(ErrorCode::SessionUnknown);
        }
        if target != env.to_device_id {
            return Err(ErrorCode::PermissionDenied);
        }
        let is_request = match &env.body {
            Some(peer_envelope::Body::ConnectRequest(raw)) => {
                if requested {
                    return Err(ErrorCode::UnexpectedMessage);
                }
                let ok = ConnectRequest::decode(raw.as_slice()).is_ok_and(|r| {
                    r.target_device_id == target && r.controller_pk.len() == PUBLIC_KEY_LEN
                });
                if !ok {
                    return Err(ErrorCode::MalformedMessage);
                }
                true
            }
            _ if !requested => return Err(ErrorCode::UnexpectedMessage),
            _ => false,
        };
        let session_id = env.session_id.clone();
        self.signal
            .send(signal_message::Body::Peer(env))
            .map_err(|e| match e {
                SendError::Offline => ErrorCode::SignalOffline,
                SendError::Full => ErrorCode::RateLimited,
            })?;
        if is_request {
            self.router.set_requested(&session_id);
        }
        Ok(())
    }

    fn reject(&self, env: &PeerEnvelope, code: ErrorCode, retry_after_s: u32) {
        tracing::info!(
            "connection request from {} refused: {}",
            env.from_device_id,
            code.as_str_name()
        );
        let reply = PeerEnvelope {
            session_id: env.session_id.clone(),
            to_device_id: env.from_device_id.clone(),
            body: Some(peer_envelope::Body::ConnectReject(ConnectReject {
                code: code.into(),
                retry_after_s,
            })),
            ..Default::default()
        };
        if let Err(e) = self.signal.send(signal_message::Body::Peer(reply)) {
            tracing::debug!("cannot answer the connection request: {e}");
        }
    }

    /// Protocol §6.2 steps 1–6 for a new `ConnectRequest`.
    fn on_request(&mut self, env: PeerEnvelope) {
        let Some(peer_envelope::Body::ConnectRequest(raw)) = &env.body else {
            return;
        };
        let my_id = match &*self.signal.status().borrow() {
            Status::Online { device_id } => device_id.clone(),
            _ => return,
        };
        // The sender's ID comes from the server unchecked; it reaches the
        // signed controller list, the prompt and the tray, so a malformed
        // one is dropped like a malformed request (review of PR #72, M1).
        let Ok(device) = DeviceId::parse(&env.from_device_id) else {
            tracing::debug!(
                "ConnectRequest from a malformed device ID ({} bytes) ignored",
                env.from_device_id.len()
            );
            return;
        };
        let device = device.as_str().to_owned();
        let req = match IncomingRequest::parse(&env.session_id, raw, PROTOCOL_MAJOR, &my_id) {
            Ok(r) => r,
            Err(f) => {
                tracing::debug!("ConnectRequest from {device}: {f}");
                // Malformed requests get no answer (protocol §3.4); a
                // version mismatch does, so the user learns why.
                if f.code == ErrorCode::ProtocolUnsupported {
                    self.reject(&env, f.code, 0);
                }
                return;
            }
        };
        let pk = req.controller_pk.to_bytes();
        // From the server, not verified (audit design §2.2).
        let peer = audit::Peer::new(
            &device,
            &pk,
            env.peer_context.as_ref().map(|c| c.controller_ip.as_str()),
            env.peer_context
                .as_ref()
                .map(|c| c.controller_country.as_str()),
        );
        if !self.deps.controllers.allows(&pk) {
            self.deps
                .recent
                .note(&pk, &device, Outcome::NotAllowed, now_s());
            note(
                &*self.deps.audit,
                audit::Event::AuthFailed {
                    session: session_hex(&req.session_id),
                    controller: peer,
                    kind: audit::FailKind::NotAllowed,
                },
            );
            self.reject(&env, ErrorCode::NotAllowed, 0);
            return;
        }
        // The server fills in `PeerContext`; it is not trusted, but faking
        // it only makes the device harder to reach (design §2.1).
        let ip = env
            .peer_context
            .as_ref()
            .and_then(|c| c.controller_ip.parse().ok());
        // DEVICE when the key is a trusted device and the controller
        // offers it (design §3.4); chosen before the limiter, which treats
        // DEVICE logins differently. The key is looked up again when the
        // signature arrives (review of PR #70, N2).
        let device_auth = self.deps.controllers.trusted_key(&pk).is_some()
            && req
                .request
                .preferred_auth
                .contains(&i32::from(AuthMethod::AuthDevice));
        let caller = Caller {
            pk: &pk,
            device_id: &device,
            ip,
            kind: if device_auth {
                AuthKind::Device
            } else {
                AuthKind::Password
            },
        };
        if let Err(retry) = self.deps.limiter.admit(&caller, Instant::now()) {
            self.deps.audit.refused();
            self.reject(&env, ErrorCode::RateLimited, retry);
            return;
        }
        if !self.has_slot(&(device.clone(), pk)) {
            self.reject(&env, ErrorCode::RateLimited, 5);
            return;
        }
        let Some(host) = self.deps.host.clone() else {
            self.reject(&env, ErrorCode::AuthMethodUnavailable, 0);
            return;
        };
        let agent_pk = self.deps.key.public_key();
        let record = match auth_store::load_password(&*self.deps.store, &agent_pk) {
            // A trusted device needs no password record.
            _ if device_auth => None,
            Ok(Some(r)) => Some(r),
            Ok(None) => {
                // No password set: nothing to log in with (design §6.2).
                self.reject(&env, ErrorCode::AuthMethodUnavailable, 0);
                return;
            }
            Err(e) => {
                tracing::error!("cannot read the password record: {e}");
                self.reject(&env, ErrorCode::Internal, 0);
                return;
            }
        };
        let second_factor = match StoredSecondFactor::load(self.deps.store.clone()) {
            // DEVICE has no second factor: the key is the proof.
            _ if device_auth => None,
            Ok(sf) => sf,
            Err(e) => {
                tracing::error!("cannot read the TOTP settings: {e}");
                self.reject(&env, ErrorCode::Internal, 0);
                return;
            }
        };
        let method = if device_auth {
            AuthMethod::AuthDevice
        } else {
            AuthMethod::AuthOpaque
        };
        let (establish, accept) = match AgentEstablish::accept_with(
            Instant::now(),
            &req,
            &agent_pk,
            self.deps.version.clone(),
            method,
            second_factor.is_some(),
        ) {
            Ok(a) => a,
            Err(f) => {
                tracing::debug!("ConnectRequest from {device}: {f}");
                self.reject(&env, f.code, 0);
                return;
            }
        };
        if self.router.add_incoming(&env.session_id, &device).is_err() {
            return;
        }
        let reply = PeerEnvelope {
            session_id: env.session_id.clone(),
            to_device_id: device.clone(),
            body: Some(peer_envelope::Body::ConnectAccept(accept)),
            ..Default::default()
        };
        if let Err(e) = self.signal.send(signal_message::Body::Peer(reply)) {
            tracing::debug!("cannot accept the connection request: {e}");
            self.router.remove_incoming(&env.session_id);
            return;
        }
        let id = req.session_id;
        let (tx, inbox) = mpsc::channel(SESSION_QUEUE);
        let (cmd_tx, commands) = mpsc::unbounded_channel();
        tracing::info!("connection request from {device} accepted, session {id:?}");
        let task = Incoming {
            id,
            controller_device: device.clone(),
            peer: peer.clone(),
            establish,
            record,
            second_factor,
            agent_key: self.deps.key.clone(),
            trust: Trust {
                list: self.deps.controllers.clone(),
                audit: self.deps.audit.clone(),
                pk,
                device_id: device.clone(),
                peer: peer.clone(),
            },
            recent: self.deps.recent.clone(),
            trust_ask: None,
            store: self.deps.store.clone(),
            signal: self.signal.clone(),
            limiter: self.deps.limiter.clone(),
            audit: self.deps.audit.clone(),
            host,
            shared: self.shared.clone(),
            options: self.deps.options.clone(),
            inbox,
            commands,
            manager: self.from_tx.clone(),
            requeued: Vec::new(),
            turn: None,
            ke1_seen: false,
            attempt: None,
            code: CodeState::None,
        };
        let abort = tokio::spawn(task.run()).abort_handle();
        self.sessions.insert(
            id,
            Entry {
                tx,
                commands: cmd_tx,
                abort,
                device,
                controller_pk: pk,
                peer,
                phase: Phase::Establishing,
                active_since_s: None,
                recovering: false,
            },
        );
    }

    /// Whether a new session from `pk` may start authenticating.
    fn has_slot(&mut self, who: &Who) -> bool {
        let now = Instant::now();
        self.known
            .retain(|_, t| now.saturating_duration_since(*t) < KNOWN_FOR);
        let establishing: Vec<Who> = self
            .sessions
            .values()
            .filter(|e| e.phase == Phase::Establishing)
            .map(|e| (e.device.clone(), e.controller_pk))
            .collect();
        slot_free(&establishing, who, self.known.contains_key(who))
    }

    pub fn on_session(&mut self, msg: FromSession) {
        match msg {
            FromSession::Authenticated {
                session,
                controller_pk,
                auth,
                admit,
            } => self.admit(session, controller_pk, auth, admit),
            FromSession::TrustAsk {
                session,
                name,
                short_key,
            } => {
                let Some(e) = self.sessions.get(&session) else {
                    return;
                };
                if !self.prompts || self.prompt.is_some() {
                    let _ = e.commands.send(Command::TrustAnswer(Answer::Unavailable));
                    return;
                }
                self.prompt = Some(TrustPrompt {
                    session,
                    name,
                    device_id: e.device.clone(),
                    short_key,
                });
            }
            FromSession::TrustAskDone { session } => {
                if self.prompt.as_ref().is_some_and(|p| p.session == session) {
                    self.prompt = None;
                }
            }
            FromSession::TrustNotice(n) => self.notices.push(n),
            FromSession::Recovering { session, on } => {
                if let Some(e) = self.sessions.get_mut(&session) {
                    e.recovering = on;
                }
            }
            FromSession::Ended { session, reason } => {
                if self.prompt.as_ref().is_some_and(|p| p.session == session) {
                    self.prompt = None;
                }
                let used_input = self.shared.take_input(&session);
                // Failed authentications were recorded as such already;
                // only sessions that started end in the log.
                if let Some(e) = self.sessions.remove(&session)
                    && let Some(since) = e.active_since_s
                {
                    let mut used = vec![audit::Grant::View];
                    if used_input {
                        used.push(audit::Grant::Input);
                    }
                    let duration_s = now_s().saturating_sub(since);
                    tracing::info!("session {session:?}: ended after {duration_s} s: {reason:?}");
                    note(
                        &*self.deps.audit,
                        audit::Event::SessionEnded {
                            session: session_hex(&session),
                            controller: e.peer,
                            reason: reason.audit(),
                            duration_s,
                            used,
                        },
                    );
                }
                self.router.remove_incoming(session.as_bytes());
            }
        }
    }

    /// Protocol §6.9 rule 3: who is in control once a session authenticated.
    fn admit(
        &mut self,
        session: SessionId,
        controller_pk: Pk,
        auth: audit::AuthMethod,
        admit: oneshot::Sender<Admission>,
    ) {
        let now = Instant::now();
        let Some((new_device, new_peer)) = self
            .sessions
            .get(&session)
            .map(|e| (e.device.clone(), e.peer.clone()))
        else {
            return;
        };
        // Not part of the decision: a failed write only delays expiry.
        if let Err(e) = self.deps.controllers.touch(&controller_pk, now_s()) {
            tracing::warn!("cannot record the controller's last use: {e}");
        }
        self.deps
            .recent
            .note(&controller_pk, &new_device, Outcome::Succeeded, now_s());
        let who = (new_device.clone(), controller_pk);
        if self.known.len() < MAX_KNOWN || self.known.contains_key(&who) {
            self.known.insert(who, now);
        }
        // Decide and revoke under one lock: a replaced session cannot start
        // operating between the two (security review L2).
        let (decision, release) = {
            let mut a = self.shared.arbiter();
            let (holder, operating) = (a.holder(), a.is_operating(now));
            let active: Vec<ActiveSession> = self
                .sessions
                .iter()
                .filter(|(_, e)| e.phase == Phase::Active)
                .map(|(id, e)| ActiveSession {
                    session: *id,
                    controller_pk: e.controller_pk,
                    operating: operating && holder == Some(*id),
                })
                .collect();
            let decision = decide(&controller_pk, &active);
            // Recorded before anyone is replaced: a session that cannot be
            // recorded does not start and replaces nobody (audit design
            // §3.2). Under the arbiter lock, like the revocation.
            if !matches!(decision, Decision::RejectInUse) {
                let started = audit::Event::SessionStarted {
                    session: session_hex(&session),
                    controller: new_peer.clone(),
                    auth,
                    grants: vec![audit::Grant::View, audit::Grant::Input],
                };
                if self.deps.audit.record(started).is_err() {
                    drop(a);
                    if let Some(e) = self.sessions.get_mut(&session) {
                        e.phase = Phase::Ending;
                    }
                    let _ = admit.send(Admission::RejectUnrecorded);
                    return;
                }
            }
            let mut release = false;
            if let Decision::Replace(old) = &decision {
                for (id, _) in old {
                    release |= a.revoke(*id);
                }
            }
            (decision, release)
        };
        if release && let Some(h) = &self.deps.host {
            h.inject(InputJob::ReleaseAll);
        }
        match decision {
            Decision::RejectInUse => {
                note(
                    &*self.deps.audit,
                    audit::Event::SessionRefused {
                        session: session_hex(&session),
                        controller: new_peer,
                        reason: audit::RefuseReason::InUseByOther,
                    },
                );
                if let Some(e) = self.sessions.get_mut(&session) {
                    e.phase = Phase::Ending;
                }
                let _ = admit.send(Admission::RejectInUse);
            }
            Decision::Admit => {
                if let Some(e) = self.sessions.get_mut(&session) {
                    e.phase = Phase::Active;
                    e.active_since_s = Some(now_s());
                }
                let _ = admit.send(Admission::Admit);
            }
            Decision::Replace(old) => {
                if let Some(e) = self.sessions.get_mut(&session) {
                    e.phase = Phase::Active;
                    e.active_since_s = Some(now_s());
                }
                let mut waits = Vec::new();
                for (id, why) in old {
                    let Some(e) = self.sessions.get_mut(&id) else {
                        continue;
                    };
                    e.phase = Phase::Ending;
                    note(
                        &*self.deps.audit,
                        audit::Event::ControlSwitched {
                            old_session: session_hex(&id),
                            old_controller: e.peer.clone(),
                            new_session: session_hex(&session),
                            new_controller: new_peer.clone(),
                            why: match why {
                                ReplaceReason::Idle => audit::SwitchReason::Idle,
                                ReplaceReason::SameController => {
                                    audit::SwitchReason::SameController
                                }
                            },
                        },
                    );
                    let (done, wait) = oneshot::channel();
                    // Unbounded: cannot be crowded out (review M2). If the
                    // task is gone or does not answer, it is stopped.
                    let _ = e.commands.send(Command::TakeOver {
                        by_device: new_device.clone(),
                        done,
                    });
                    waits.push((id, e.device.clone(), e.abort.clone(), wait));
                }
                // The new session starts once the old ones released input
                // and said goodbye, or were stopped.
                let cleanup = self.cleanup();
                tokio::spawn(async move {
                    for (id, device, abort, w) in waits {
                        if !matches!(tokio::time::timeout(TAKE_OVER_WAIT, w).await, Ok(Ok(()))) {
                            cleanup
                                .force_end(
                                    id,
                                    &device,
                                    &abort,
                                    EndReason::TakenOver,
                                    ErrorCode::TakenOver,
                                )
                                .await;
                        }
                    }
                    let _ = admit.send(Admission::Admit);
                });
            }
        }
    }

    fn cleanup(&self) -> Cleanup {
        Cleanup {
            signal: self.signal.clone(),
            shared: self.shared.clone(),
            host: self.deps.host.clone(),
            manager: self.from_tx.clone(),
        }
    }

    /// Active sessions and their controllers' device IDs (for the
    /// indicator), in a stable order.
    /// Active sessions for the IPC status: who, since when, with input.
    pub fn active_info(&self) -> Vec<IncomingSessionInfo> {
        let holder = self.shared.arbiter().holder();
        self.active()
            .into_iter()
            .map(|(id, device)| IncomingSessionInfo {
                session_id: id.as_bytes().to_vec(),
                controller_device_id: device,
                started_at_s: self
                    .sessions
                    .get(&id)
                    .and_then(|e| e.active_since_s)
                    .unwrap_or(0),
                has_input: holder == Some(id),
            })
            .collect()
    }

    /// Whether an active session is waiting to reconnect: the banner says
    /// so (design §5.3 step 2).
    pub fn recovering(&self) -> bool {
        self.sessions
            .values()
            .any(|e| e.phase == Phase::Active && e.recovering)
    }

    pub fn active(&self) -> Vec<(SessionId, String)> {
        let mut v: Vec<(SessionId, String)> = self
            .sessions
            .iter()
            .filter(|(_, e)| e.phase == Phase::Active)
            .map(|(id, e)| (*id, e.device.clone()))
            .collect();
        // The table is a hash map; sorted, the view does not flap.
        v.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        v
    }

    /// The local user clicked "Disconnect" for `session` (security rule 5).
    /// Its input stops at once; the session then says goodbye over DTLS.
    /// One that does not end in time is stopped, as with a take-over, so
    /// the button works even when the session task is stuck.
    /// `false` if there is no such session.
    pub fn end_by_local_user(&self, session: &SessionId) -> bool {
        let Some(e) = self.sessions.get(session) else {
            return false;
        };
        tracing::info!("session {session:?}: the local user ends it");
        if self.shared.arbiter().revoke(*session)
            && let Some(h) = &self.deps.host
        {
            h.inject(InputJob::ReleaseAll);
        }
        let _ = e.commands.send(Command::EndByLocalUser);
        let (id, device, abort) = (*session, e.device.clone(), e.abort.clone());
        let cleanup = self.cleanup();
        tokio::spawn(async move {
            // The session's own goodbye takes ~200 ms.
            tokio::time::sleep(TAKE_OVER_WAIT).await;
            cleanup
                .force_end(
                    id,
                    &device,
                    &abort,
                    EndReason::LocalUser,
                    ErrorCode::EndedByLocalUser,
                )
                .await;
        });
        true
    }

    /// Ends every session (the agent is stopping) and waits briefly for
    /// them to hang up.
    pub async fn shutdown(&mut self) {
        for e in self.sessions.values() {
            let _ = e.commands.send(Command::Shutdown);
        }
        let deadline = tokio::time::Instant::now() + TAKE_OVER_WAIT;
        while !self.sessions.is_empty() {
            match tokio::time::timeout_at(deadline, self.from_rx.recv()).await {
                Ok(Some(msg)) => {
                    if let FromSession::Authenticated { admit, .. } = msg {
                        drop(admit);
                    } else {
                        self.on_session(msg);
                    }
                }
                _ => break,
            }
        }
        // Whatever did not end in time is stopped; input is released.
        let left: Vec<(SessionId, String, AbortHandle)> = self
            .sessions
            .iter()
            .map(|(id, e)| (*id, e.device.clone(), e.abort.clone()))
            .collect();
        let cleanup = self.cleanup();
        for (id, device, abort) in left {
            cleanup
                .force_end(
                    id,
                    &device,
                    &abort,
                    EndReason::Shutdown,
                    ErrorCode::EndedByLocalUser,
                )
                .await;
        }
        while let Ok(msg) = self.from_rx.try_recv() {
            if let FromSession::Ended { .. } = msg {
                self.on_session(msg);
            }
        }
    }
}

/// The slot rule for sessions still authenticating: at most
/// [`MAX_PER_CONTROLLER`] per key, and the last [`RESERVED_FOR_KNOWN`]
/// slots only for controllers that logged in recently.
fn slot_free<T: PartialEq>(establishing: &[T], who: &T, known: bool) -> bool {
    if establishing.iter().filter(|p| *p == who).count() >= MAX_PER_CONTROLLER {
        return false;
    }
    let limit = if known {
        MAX_ESTABLISHING
    } else {
        MAX_ESTABLISHING - RESERVED_FOR_KNOWN
    };
    establishing.len() < limit
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_per_controller_and_reserved_for_known_ones() {
        let a: Pk = [1; 32];
        assert!(slot_free(&[], &a, false));
        assert!(slot_free(&[a], &a, false));
        assert!(!slot_free(&[a, a], &a, false), "two per controller");
        assert!(!slot_free(&[a, a], &a, true), "known ones too");
        // Strangers fill up to 6; the last 2 stay for known controllers.
        let strangers: Vec<Pk> = (10..16u8).map(|i| [i; 32]).collect();
        assert!(!slot_free(&strangers, &[99; 32], false));
        assert!(slot_free(&strangers, &[99; 32], true));
        let full: Vec<Pk> = (10..18u8).map(|i| [i; 32]).collect();
        assert!(!slot_free(&full, &[99; 32], true));
        // Counted per (device, key): another device using the same public
        // key has its own slots.
        let mine = ("11111111111".to_owned(), a);
        let theirs = ("22222222222".to_owned(), a);
        assert!(slot_free(&[theirs.clone(), theirs.clone()], &mine, false));
        assert!(!slot_free(
            &[theirs.clone(), theirs],
            &("22222222222".to_owned(), a),
            false
        ));
    }
}

/// Ends a session task that did not answer: stops it and does what its own
/// end would have done (release input, leave the table).
#[derive(Clone)]
struct Cleanup {
    signal: SignalHandle,
    shared: Arc<Shared>,
    host: Option<Arc<Host>>,
    manager: mpsc::Sender<FromSession>,
}

impl Cleanup {
    async fn force_end(
        &self,
        id: SessionId,
        device: &str,
        abort: &AbortHandle,
        reason: EndReason,
        code: ErrorCode,
    ) {
        if abort.is_finished() {
            // It ended by itself and reported so.
            return;
        }
        tracing::warn!("session {id:?} did not answer; stopping it");
        abort.abort();
        // The controller still learns why, so it does not reconnect and
        // take control back (protocol §6.9 rule 4; re-review R2-2).
        let bye = PeerEnvelope {
            session_id: id.as_bytes().to_vec(),
            to_device_id: device.to_owned(),
            body: Some(peer_envelope::Body::Hangup(Hangup {
                reason: code.into(),
            })),
            ..Default::default()
        };
        let _ = self.signal.send(signal_message::Body::Peer(bye));
        if self.shared.arbiter().release(id)
            && let Some(h) = &self.host
        {
            h.inject(InputJob::ReleaseAll);
        }
        self.shared.peers().remove(&id);
        let _ = self
            .manager
            .send(FromSession::Ended {
                session: id,
                reason,
            })
            .await;
    }
}
