//! The session table (`docs/stage2-agent-design.md` §6.1, §6.5): answers
//! `ConnectRequest`s, starts one task per session, routes signaling
//! messages to it and applies the control policy once it authenticated.
//!
//! Everything here runs on the agent's main loop; the sessions run as their
//! own tasks and talk to it through [`FromSession`] / [`ToSession`].

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rapport_crypto::identity::PUBLIC_KEY_LEN;
use rapport_crypto::{IdentityKey, SessionId};
use rapport_keystore::SecretStore;
use rapport_protocol::PROTOCOL_MAJOR;
use rapport_protocol::v1::{
    ConnectReject, ErrorCode, PeerEnvelope, TurnCredentials, VersionInfo, peer_envelope,
    signal_message,
};
use rapport_session::establish::{AgentEstablish, FailureKind, IncomingRequest};
use tokio::sync::{mpsc, oneshot};

use super::hooks::{AccessPolicy, AuditSink, AuthLimiter};
use super::host::Host;
use super::incoming::{Admission, FromSession, Incoming, Shared, ToSession, TransportOptions};
use super::policy::{ActiveSession, Decision, decide};
use crate::auth_store::{self, StoredSecondFactor};
use crate::router::{Owner, Route, Router};
use crate::signal::{SignalHandle, Status};

type Pk = [u8; PUBLIC_KEY_LEN];

/// Sessions still authenticating at the same time; more get `RATE_LIMITED`
/// (each one holds an OPAQUE state and a task).
pub const MAX_ESTABLISHING: usize = 8;
/// Messages queued per session before the router drops them.
const SESSION_QUEUE: usize = 64;
/// How long a taken-over session gets to say goodbye.
const TAKE_OVER_WAIT: Duration = Duration::from_secs(2);

/// What the manager is built from.
pub struct Deps {
    pub key: Arc<IdentityKey>,
    pub store: Arc<dyn SecretStore>,
    pub version: VersionInfo,
    /// `None`: this platform cannot be controlled yet; requests are refused.
    pub host: Option<Arc<Host>>,
    pub access: Arc<dyn AccessPolicy>,
    pub limiter: Arc<dyn AuthLimiter>,
    pub audit: Arc<dyn AuditSink>,
    pub transport: TransportOptions,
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
    device: String,
    controller_pk: Pk,
    phase: Phase,
}

pub struct Manager {
    deps: Deps,
    signal: SignalHandle,
    router: Router,
    sessions: HashMap<SessionId, Entry>,
    shared: Arc<Shared>,
    from_tx: mpsc::Sender<FromSession>,
    from_rx: mpsc::Receiver<FromSession>,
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
            from_tx,
            from_rx,
        }
    }

    /// The next message from a session (for the main loop's `select!`).
    pub async fn next(&mut self) -> Option<FromSession> {
        self.from_rx.recv().await
    }

    pub fn on_envelope(&mut self, env: PeerEnvelope) {
        match self.router.route(env) {
            Route::NewIncoming(env) => self.on_request(env),
            Route::Incoming(env) => {
                let Ok(id) = SessionId::from_bytes(&env.session_id) else {
                    return;
                };
                if let Some(e) = self.sessions.get(&id)
                    && e.tx.try_send(ToSession::Envelope(env)).is_err()
                {
                    tracing::debug!("session {id:?} is not keeping up; message dropped");
                }
            }
            // The local controller's sessions arrive with task 2.5.
            Route::Local(..) => tracing::debug!("message for a local session dropped"),
            Route::Drop(why) => tracing::debug!("dropped envelope: {why}"),
        }
    }

    pub fn on_turn(&mut self, t: TurnCredentials) {
        if self.router.owner(&t.session_id) != Some(Owner::Incoming) {
            return;
        }
        if let Ok(id) = SessionId::from_bytes(&t.session_id)
            && let Some(e) = self.sessions.get(&id)
        {
            let _ = e.tx.try_send(ToSession::Turn(t));
        }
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
        let req = match IncomingRequest::parse(&env.session_id, raw, PROTOCOL_MAJOR, &my_id) {
            Ok(r) => r,
            Err(f) => {
                tracing::debug!("ConnectRequest from {}: {f}", env.from_device_id);
                // Malformed requests get no answer (protocol §3.4); a
                // version mismatch does, so the user learns why.
                if f.code == ErrorCode::ProtocolUnsupported {
                    self.reject(&env, f.code, 0);
                }
                return;
            }
        };
        let pk = req.controller_pk.to_bytes();
        let device = env.from_device_id.clone();
        if !self.deps.access.allows(&device, &pk) {
            self.deps
                .audit
                .auth_failed(&req.session_id, &device, FailureKind::Protocol);
            self.reject(&env, ErrorCode::NotAllowed, 0);
            return;
        }
        if let Err(retry) = self.deps.limiter.check(&pk, Instant::now()) {
            self.reject(&env, ErrorCode::RateLimited, retry);
            return;
        }
        let establishing = self
            .sessions
            .values()
            .filter(|e| e.phase == Phase::Establishing)
            .count();
        if establishing >= MAX_ESTABLISHING {
            self.reject(&env, ErrorCode::RateLimited, 5);
            return;
        }
        let Some(host) = self.deps.host.clone() else {
            self.reject(&env, ErrorCode::AuthMethodUnavailable, 0);
            return;
        };
        let agent_pk = self.deps.key.public_key();
        let record = match auth_store::load_password(&*self.deps.store, &agent_pk) {
            Ok(Some(r)) => r,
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
            Ok(sf) => sf,
            Err(e) => {
                tracing::error!("cannot read the TOTP settings: {e}");
                self.reject(&env, ErrorCode::Internal, 0);
                return;
            }
        };
        let (establish, accept) = match AgentEstablish::accept(
            Instant::now(),
            &req,
            &agent_pk,
            self.deps.version.clone(),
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
        self.sessions.insert(
            id,
            Entry {
                tx,
                device: device.clone(),
                controller_pk: pk,
                phase: Phase::Establishing,
            },
        );
        tracing::info!("connection request from {device} accepted, session {id:?}");
        let task = Incoming {
            id,
            controller_device: device,
            establish,
            record,
            second_factor,
            signal: self.signal.clone(),
            limiter: self.deps.limiter.clone(),
            audit: self.deps.audit.clone(),
            host,
            shared: self.shared.clone(),
            transport: self.deps.transport.clone(),
            inbox,
            manager: self.from_tx.clone(),
            requeued: Vec::new(),
        };
        tokio::spawn(task.run());
    }

    pub fn on_session(&mut self, msg: FromSession) {
        match msg {
            FromSession::Authenticated {
                session,
                controller_pk,
                admit,
            } => self.admit(session, controller_pk, admit),
            FromSession::Ended { session, reason } => {
                // Failed authentications were logged as such already.
                if let Some(e) = self.sessions.remove(&session)
                    && e.phase != Phase::Establishing
                {
                    self.deps.audit.session_ended(&session, &e.device, reason);
                }
                self.router.remove_incoming(session.as_bytes());
            }
        }
    }

    /// Protocol §6.9 rule 3: who is in control once a session authenticated.
    fn admit(&mut self, session: SessionId, controller_pk: Pk, admit: oneshot::Sender<Admission>) {
        let now = Instant::now();
        let (holder, operating) = {
            let a = self.shared.arbiter();
            (a.holder(), a.is_operating(now))
        };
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
        let Some(new_device) = self.sessions.get(&session).map(|e| e.device.clone()) else {
            return;
        };
        match decision {
            Decision::RejectInUse => {
                if let Some(e) = self.sessions.get_mut(&session) {
                    e.phase = Phase::Ending;
                }
                let _ = admit.send(Admission::RejectInUse);
            }
            Decision::Admit => {
                if let Some(e) = self.sessions.get_mut(&session) {
                    e.phase = Phase::Active;
                }
                let _ = admit.send(Admission::Admit);
            }
            Decision::Replace(old) => {
                if let Some(e) = self.sessions.get_mut(&session) {
                    e.phase = Phase::Active;
                }
                let mut waits = Vec::new();
                for (id, _reason) in old {
                    let Some(e) = self.sessions.get_mut(&id) else {
                        continue;
                    };
                    e.phase = Phase::Ending;
                    self.deps
                        .audit
                        .control_switched(&id, &e.device, &session, &new_device);
                    let (done, wait) = oneshot::channel();
                    let msg = ToSession::TakeOver {
                        by_device: new_device.clone(),
                        done,
                    };
                    if e.tx.try_send(msg).is_ok() {
                        waits.push(wait);
                    }
                }
                // The new session starts once the old ones released input
                // and said goodbye (or did not in time).
                tokio::spawn(async move {
                    for w in waits {
                        let _ = tokio::time::timeout(TAKE_OVER_WAIT, w).await;
                    }
                    let _ = admit.send(Admission::Admit);
                });
            }
        }
    }

    /// Ends every session (the agent is stopping) and waits briefly for
    /// them to hang up.
    pub async fn shutdown(&mut self) {
        for e in self.sessions.values() {
            let _ = e.tx.try_send(ToSession::Shutdown);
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
    }
}
