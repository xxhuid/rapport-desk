//! One incoming session, from `ConnectAccept` to the end
//! (`docs/stage2-agent-design.md` §6.1–§6.5). Runs as its own task and
//! talks to the manager by messages only.
//!
//! 1. **Authentication** (`rapport_session::establish`): KE1 → KE2, KE3 and
//!    the sealed `ControllerProof`, second factor and `Offer`. Nothing else
//!    is accepted before that; any failure ends the attempt with a coarse
//!    `Hangup`.
//! 2. **Admission**: `SessionEstablished` to the server, then the manager
//!    applies the control policy (protocol §6.9).
//! 3. **WebRTC**: the `Offer`'s fingerprint must match its SDP; the answer
//!    and the candidates travel sealed; once DTLS is up the peer's
//!    certificate must match the sealed fingerprint (security rule 2).
//!    Nothing from the data channels is processed before that.
//! 4. **Streaming**: the picture from the shared pipeline; input through the
//!    input arbiter.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rapport_crypto::identity::PUBLIC_KEY_LEN;
use rapport_crypto::{IdentityKey, PasswordRecord, SessionId};
use rapport_keystore::SecretStore;
use rapport_protocol::Channel;
use rapport_protocol::v1::{
    ControlMessage, ErrorCode, Hangup, IceCandidate as SealedCandidate, IceEndOfCandidates, Notice,
    NoticeKind, NoticeLevel, PeerEnvelope, Permission, QualityMode, Sealed, SessionDescription,
    SessionEstablished, TurnCredentials, TurnRefresh, control_message, peer_envelope,
    sealed_payload, signal_message,
};
use rapport_protocol::v1::{PathReport, PathType};
use rapport_session::establish::{
    AgentEstablish, AgentProgress, Failure, FailureKind, SealedChannel, SecondFactor,
    SecondFactorError, check_description,
};
use rapport_session::log_limit::LogLimit;
use rapport_session::path::{PathLog, PathLogLine, combined_path};
use rapport_session::recovery::{RestartGate, TURN_REFRESH_MARGIN};
use rapport_session::{AgentAction, AgentSession, Cause, Outgoing};
use rapport_transport::{
    Event, IceCandidate, IceServer, Peer, Role, TransportConfig, sdp_fingerprint,
};
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, oneshot};

use super::arbiter::{InputArbiter, Refusal, Verdict};
use super::hooks::{AuditSink, AuthLimiter, EndReason, fail_kind, note, session_hex};
use super::host::{GateClosed, Host, InputJob};
use super::limits::{AttemptId, AuthKind, Caller, Counted, Refusal as LimitRefusal};
use super::trust::{ASK_TIMEOUT, Answer, Standing, Step, Trust, TrustNotice};
use crate::auth_store::{CodeUsed, StoredSecondFactor};
use crate::controllers::{Outcome, RecentControllers};
use crate::media::quality::NATIVE;
use crate::media::{DesktopState, MediaEvent, StreamLimits, Subscription};
use crate::signal::{Hurry, SignalHandle};
use rapport_protocol::audit;

type Pk = [u8; PUBLIC_KEY_LEN];

/// State shared by every session of the process.
#[derive(Default)]
pub struct Shared {
    arbiter: Mutex<InputArbiter>,
    /// Controller device IDs of the active sessions, for notices that name
    /// the other controller.
    peers: Mutex<HashMap<SessionId, String>>,
    /// Sessions whose remote input was injected (audit `used`).
    inputs: Mutex<HashSet<SessionId>>,
}

impl Shared {
    pub fn arbiter(&self) -> MutexGuard<'_, InputArbiter> {
        self.arbiter.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn peers(&self) -> MutexGuard<'_, HashMap<SessionId, String>> {
        self.peers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn note_input(&self, session: SessionId) {
        self.inputs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(session);
    }

    /// Whether `session` injected input; forgets it.
    pub fn take_input(&self, session: &SessionId) -> bool {
        self.inputs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(session)
    }
}

/// Settings for incoming sessions.
#[derive(Debug, Clone)]
pub struct SessionOptions {
    /// KE1 must arrive this long after `ConnectAccept`, or the slot is
    /// freed (security review M3; the 60 s authentication timeout still
    /// covers the rest).
    pub ke1_timeout: Duration,
    /// Local UDP sockets for host candidates (`0.0.0.0:0`: all interfaces).
    pub udp_addrs: Vec<String>,
    /// Use the TURN servers from the signaling server.
    pub use_relay: bool,
    /// WebRTC must be up this long after admission.
    pub connect_timeout: Duration,
    pub max_kbps: u32,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            ke1_timeout: Duration::from_secs(10),
            udp_addrs: vec!["0.0.0.0:0".into()],
            use_relay: true,
            connect_timeout: Duration::from_secs(30),
            max_kbps: 20_000,
        }
    }
}

/// Signaling traffic from the manager to a session (bounded queue: the
/// signaling server decides how much of it there is).
#[derive(Debug)]
pub enum ToSession {
    Envelope(PeerEnvelope),
    Turn(TurnCredentials),
}

/// Orders from the manager. They travel on their own unbounded channel so
/// a flood of envelopes cannot crowd them out (security review M2); only
/// the manager sends them, a few per session at most.
#[derive(Debug)]
pub enum Command {
    /// Another controller takes over (protocol §6.9 rule 4): release input,
    /// tell the controller, hang up; then signal `done`.
    TakeOver {
        by_device: String,
        done: oneshot::Sender<()>,
    },
    Shutdown,
    /// The local user ends this session: release input, tell the
    /// controller over DTLS, hang up (`ENDED_BY_LOCAL_USER`).
    EndByLocalUser,
    /// The answer to this session's trust prompt.
    TrustAnswer(Answer),
}

/// The manager's answer once the session authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    Admit,
    RejectInUse,
    /// The start could not be recorded (audit design §3.2).
    RejectUnrecorded,
}

/// From a session to the manager.
#[derive(Debug)]
pub enum FromSession {
    Authenticated {
        session: SessionId,
        controller_pk: Pk,
        auth: audit::AuthMethod,
        admit: oneshot::Sender<Admission>,
    },
    Ended {
        session: SessionId,
        reason: EndReason,
    },
    /// The connection broke and the session waits for the controller's ICE
    /// restart (`true`), or is back (`false`); the banner says so.
    Recovering {
        session: SessionId,
        on: bool,
    },
    /// Show the trust prompt (design §3.3); answered with
    /// [`Command::TrustAnswer`].
    TrustAsk {
        session: SessionId,
        name: String,
        short_key: String,
    },
    /// The prompt is no longer needed (timed out).
    TrustAskDone {
        session: SessionId,
    },
    TrustNotice(TrustNotice),
}

/// A trust prompt this session is waiting for.
pub struct TrustAsk {
    name: String,
    deadline: Instant,
    /// Holds queued remote input back at the injector until answered.
    _gate: GateClosed,
}

/// The stored second factor, with every code counted as wrong before it
/// is checked and withdrawn when it was right (review of PR #58,
/// finding 1): sessions parked at the code step cannot together submit
/// more codes than the limit allows.
struct CountedCode<'a> {
    inner: &'a mut StoredSecondFactor,
    limiter: &'a dyn AuthLimiter,
    code: &'a mut CodeState,
}

/// What became of this session's second-factor code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CodeState {
    /// No code was checked (none sent yet, or TOTP is off).
    #[default]
    None,
    /// Counted by [`CountedCode`].
    Counted,
    /// Refused unchecked: the second-factor lockout is on.
    Locked,
}

impl SecondFactor for CountedCode<'_> {
    fn verify(&mut self, code: &str, now_s: u64) -> Result<(), SecondFactorError> {
        let id = match self.limiter.begin_second_factor(Instant::now()) {
            Ok(id) => id,
            // Locked: refused like a wrong code, without checking it.
            Err(LimitRefusal::Locked(_)) => {
                *self.code = CodeState::Locked;
                return Err(SecondFactorError::Invalid);
            }
            Err(LimitRefusal::Fault) => return Err(SecondFactorError::LocalFault),
        };
        *self.code = CodeState::Counted;
        let result = self.inner.verify(code, now_s);
        if !matches!(result, Err(SecondFactorError::Invalid)) {
            self.limiter.withdraw_second_factor(id);
        }
        result
    }
}

/// Everything a session task needs.
pub struct Incoming {
    pub id: SessionId,
    pub controller_device: String,
    /// The controller as the audit log records it.
    pub peer: audit::Peer,
    pub establish: AgentEstablish,
    /// `None` for a trusted device (DEVICE authentication).
    pub record: Option<PasswordRecord>,
    pub second_factor: Option<StoredSecondFactor>,
    /// Signs this side of DEVICE authentication.
    pub agent_key: Arc<IdentityKey>,
    pub trust: Trust,
    pub recent: Arc<RecentControllers>,
    pub trust_ask: Option<TrustAsk>,
    /// For the second-factor re-check (review L3).
    pub store: Arc<dyn SecretStore>,
    pub signal: SignalHandle,
    pub limiter: Arc<dyn AuthLimiter>,
    pub audit: Arc<dyn AuditSink>,
    pub host: Arc<Host>,
    pub shared: Arc<Shared>,
    pub options: SessionOptions,
    pub inbox: mpsc::Receiver<ToSession>,
    pub commands: mpsc::UnboundedReceiver<Command>,
    pub manager: mpsc::Sender<FromSession>,
    /// Messages taken from `inbox` while looking for TURN credentials;
    /// handled first by the live loop.
    pub requeued: Vec<ToSession>,
    /// TURN credentials that arrived while authenticating: the signaling
    /// server sends them right after `ConnectAccept`, well before the
    /// offer. The latest one wins.
    pub turn: Option<TurnCredentials>,
    pub ke1_seen: bool,
    /// The failure counted at KE1, to withdraw it after a local fault.
    pub attempt: Option<AttemptId>,
    pub code: CodeState,
}

/// How the session ended: the reason and the code for the controller
/// (`None`: nothing to send).
struct End {
    reason: EndReason,
    code: Option<ErrorCode>,
}

impl End {
    fn new(reason: EndReason, code: ErrorCode) -> Self {
        Self {
            reason,
            code: Some(code),
        }
    }

    fn quiet(reason: EndReason) -> Self {
        Self { reason, code: None }
    }
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Not authenticated yet: what the auth loop hands on.
struct Authenticated {
    offer: SessionDescription,
    channel: SealedChannel,
    /// Sealed messages that came after the `Offer` in the same envelope.
    pending: Vec<Sealed>,
}

impl Incoming {
    pub async fn run(mut self) {
        let end = self.serve().await;
        let id = self.id;
        if let Some(code) = end.code {
            self.send(peer_envelope::Body::Hangup(Hangup {
                reason: code.into(),
            }));
        }
        if self.shared.arbiter().release(id) {
            self.host.inject(InputJob::ReleaseAll);
        }
        self.shared.peers().remove(&id);
        let _ = self
            .manager
            .send(FromSession::Ended {
                session: id,
                reason: end.reason,
            })
            .await;
    }

    async fn serve(&mut self) -> End {
        let auth = match self.authenticate().await {
            Ok(a) => a,
            Err(end) => return end,
        };
        self.send(peer_envelope::Body::SessionEstablished(
            SessionEstablished {},
        ));
        let method = self.auth_method();
        let (tx, rx) = oneshot::channel();
        let asked = self
            .manager
            .send(FromSession::Authenticated {
                session: self.id,
                controller_pk: self.establish.controller_pk().to_bytes(),
                auth: method,
                admit: tx,
            })
            .await;
        if asked.is_err() {
            // The manager is gone: the agent is shutting down.
            return End::new(EndReason::Shutdown, ErrorCode::EndedByLocalUser);
        }
        // While waiting (a replaced session says goodbye first), this one
        // may itself be taken over or stopped (security review L1).
        let mut rx = rx;
        let admission = loop {
            tokio::select! {
                a = &mut rx => break a,
                cmd = self.commands.recv() => match cmd {
                    Some(Command::TakeOver { done, .. }) => {
                        let _ = done.send(());
                        return End::new(EndReason::TakenOver, ErrorCode::TakenOver);
                    }
                    Some(Command::EndByLocalUser) => {
                        return End::new(EndReason::LocalUser, ErrorCode::EndedByLocalUser);
                    }
                    Some(Command::Shutdown) | None => {
                        return End::new(EndReason::Shutdown, ErrorCode::EndedByLocalUser);
                    }
                    // No prompt before the session is live.
                    Some(Command::TrustAnswer(_)) => {}
                },
            }
        };
        match admission {
            Ok(Admission::Admit) => {}
            Ok(Admission::RejectInUse) => {
                return End::new(EndReason::InUseByOther, ErrorCode::InUseByOther);
            }
            Ok(Admission::RejectUnrecorded) => {
                return End::new(EndReason::Error, ErrorCode::Internal);
            }
            Err(_) => return End::new(EndReason::Shutdown, ErrorCode::EndedByLocalUser),
        }
        self.shared
            .peers()
            .insert(self.id, self.controller_device.clone());
        self.stream(auth).await
    }

    /// Puts a message for the controller on the signaling connection.
    /// Failures are logged: the session's own timeouts handle a lost link.
    fn send(&self, body: peer_envelope::Body) {
        self.send_envelope(body, Vec::new());
    }

    fn send_envelope(&self, body: peer_envelope::Body, piggyback: Vec<Sealed>) {
        let env = PeerEnvelope {
            session_id: self.id.as_bytes().to_vec(),
            to_device_id: self.controller_device.clone(),
            body: Some(body),
            piggyback_sealed: piggyback,
            ..Default::default()
        };
        if let Err(e) = self.signal.send(signal_message::Body::Peer(env)) {
            tracing::debug!("session {:?}: cannot send: {e}", self.id);
        }
    }

    fn device_auth(&self) -> bool {
        self.establish.method() == rapport_protocol::v1::AuthMethod::AuthDevice
    }

    /// How this login proved itself; a used recovery code is recorded.
    fn auth_method(&self) -> audit::AuthMethod {
        if self.device_auth() {
            return audit::AuthMethod::Device;
        }
        match self
            .second_factor
            .as_ref()
            .and_then(StoredSecondFactor::used)
        {
            None => audit::AuthMethod::Password,
            Some(CodeUsed::Totp) => audit::AuthMethod::PasswordTotp,
            Some(CodeUsed::Recovery { left }) => {
                note(
                    &*self.audit,
                    audit::Event::RecoveryCodeUsed {
                        session: session_hex(&self.id),
                        controller: self.peer.clone(),
                        left: u32::try_from(left).unwrap_or(u32::MAX),
                    },
                );
                audit::AuthMethod::PasswordRecoveryCode
            }
        }
    }

    fn fail(&self, f: &Failure) -> End {
        if f.kind != FailureKind::Local {
            self.recent.note(
                &self.trust.pk,
                &self.controller_device,
                Outcome::Failed,
                now_s(),
            );
        }
        note(
            &*self.audit,
            audit::Event::AuthFailed {
                session: session_hex(&self.id),
                controller: self.peer.clone(),
                kind: fail_kind(f.kind),
            },
        );
        // A fault on this side is not the controller's failure. (Wrong
        // codes are counted before they are checked, `CountedCode`.)
        if f.kind == FailureKind::Local {
            self.withdraw_attempt();
        }
        // Past the password with TOTP required, but no code checked (none
        // sent): counted too, so someone who has the password still sets
        // off the warning (re-review of PR #58, A). Not when TOTP was only
        // turned on during the login (no code was asked for).
        // (Locked or unsaved: nothing more to count; refused either way.)
        if f.kind == FailureKind::SecondFactor
            && self.code == CodeState::None
            && self.second_factor.is_some()
        {
            let _ = self.limiter.begin_second_factor(Instant::now());
        }
        // Refused because of the lockout, not a wrong code: say so (B).
        if self.code == CodeState::Locked {
            tracing::debug!("session {:?}: {f}", self.id);
            return End::new(EndReason::NotAuthenticated, ErrorCode::RateLimited);
        }
        tracing::debug!("session {:?}: {f}", self.id);
        End::new(EndReason::NotAuthenticated, f.code)
    }

    // -- 1. authentication -------------------------------------------------

    async fn authenticate(&mut self) -> Result<Authenticated, End> {
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        let ke1_deadline = Instant::now() + self.options.ke1_timeout;
        loop {
            tokio::select! {
                msg = self.inbox.recv() => match msg {
                    None => return Err(End::quiet(EndReason::Shutdown)),
                    // Kept for when WebRTC starts; the latest one wins.
                    Some(ToSession::Turn(t)) => self.turn = Some(t),
                    Some(ToSession::Envelope(env)) => {
                        if let Some(auth) = self.on_auth_envelope(env)? {
                            return Ok(auth);
                        }
                    }
                },
                cmd = self.commands.recv() => match cmd {
                    Some(Command::TakeOver { done, .. }) => {
                        // Not active: nothing to hand over.
                        let _ = done.send(());
                    }
                    // Not active yet: the indicator does not show it.
                    Some(Command::EndByLocalUser) => {
                        return Err(End::new(EndReason::LocalUser, ErrorCode::EndedByLocalUser));
                    }
                    Some(Command::Shutdown) | None => {
                        return Err(End::new(EndReason::Shutdown, ErrorCode::EndedByLocalUser));
                    }
                    // No prompt before the session is live.
                    Some(Command::TrustAnswer(_)) => {}
                },
                _ = tick.tick() => {
                    let now = Instant::now();
                    if !self.ke1_seen && now >= ke1_deadline {
                        // Not a failed login (nothing was tried): just free
                        // the slot.
                        tracing::debug!("session {:?}: no KE1 in time", self.id);
                        return Err(End::new(EndReason::NotAuthenticated, ErrorCode::SessionTimeout));
                    }
                    if let Err(f) = self.establish.check_timeout(now) {
                        return Err(self.fail(&f));
                    }
                }
            }
        }
    }

    fn on_auth_envelope(&mut self, env: PeerEnvelope) -> Result<Option<Authenticated>, End> {
        let now = Instant::now();
        let pk = self.establish.controller_pk().to_bytes();
        match env.body {
            Some(peer_envelope::Body::OpaqueKe1(ke1)) => {
                self.ke1_seen = true;
                // Counted before KE1 is looked at (design §6.3); refused if
                // the key or the device got locked since the request was
                // accepted (review M1).
                let caller = Caller {
                    pk: &pk,
                    device_id: &self.controller_device,
                    ip: None,
                    kind: AuthKind::Password,
                };
                let attempt = match self.limiter.begin_attempt(&caller, now) {
                    Ok(Counted { attempt, id }) => {
                        self.attempt = Some(id);
                        attempt
                    }
                    Err(LimitRefusal::Fault) => {
                        return Err(End::new(EndReason::Error, ErrorCode::Internal));
                    }
                    Err(LimitRefusal::Locked(retry)) => {
                        self.audit.refused();
                        tracing::info!(
                            "session {:?}: login from {} refused, locked for {retry} s",
                            self.id,
                            self.controller_device
                        );
                        return Err(End::new(
                            EndReason::NotAuthenticated,
                            ErrorCode::RateLimited,
                        ));
                    }
                };
                let Some(record) = &self.record else {
                    // A DEVICE session: KE1 is out of order.
                    return Err(self.fail(&Failure {
                        code: ErrorCode::AuthFailed,
                        kind: FailureKind::Protocol,
                        reason: "KE1 in a DEVICE session",
                    }));
                };
                match self.establish.on_ke1(now, record, &ke1, attempt) {
                    Ok(ke2) => {
                        self.send(peer_envelope::Body::OpaqueKe2(ke2));
                        Ok(None)
                    }
                    Err(f) => Err(self.fail(&f)),
                }
            }
            Some(peer_envelope::Body::DeviceAuth1(raw)) => {
                self.ke1_seen = true;
                // Per-IP limit only (design §3.4): a trusted device is not
                // locked out by someone else's wrong passwords.
                let caller = Caller {
                    pk: &pk,
                    device_id: &self.controller_device,
                    ip: None,
                    kind: AuthKind::Device,
                };
                let attempt = match self.limiter.begin_attempt(&caller, now) {
                    Ok(Counted { attempt, id }) => {
                        self.attempt = Some(id);
                        attempt
                    }
                    Err(LimitRefusal::Fault) => {
                        return Err(End::new(EndReason::Error, ErrorCode::Internal));
                    }
                    Err(LimitRefusal::Locked(_)) => {
                        self.audit.refused();
                        return Err(End::new(
                            EndReason::NotAuthenticated,
                            ErrorCode::RateLimited,
                        ));
                    }
                };
                match self
                    .establish
                    .on_device_auth1(now, &self.agent_key, &raw, attempt)
                {
                    Ok(reply) => {
                        self.send(peer_envelope::Body::DeviceAuth2(reply));
                        Ok(None)
                    }
                    Err(f) => Err(self.fail(&f)),
                }
            }
            Some(peer_envelope::Body::DeviceAuth3(raw)) => {
                // Looked up again: it may have been removed since the
                // request was accepted (review of PR #70, N2).
                let Some(trusted) = self.trust.list.trusted_key(&pk) else {
                    return Err(self.fail(&Failure {
                        code: ErrorCode::AuthFailed,
                        kind: FailureKind::Proof,
                        reason: "no longer a trusted device",
                    }));
                };
                if let Err(f) = self.establish.on_device_auth3(now, &trusted, &raw) {
                    return Err(self.fail(&f));
                }
                self.on_sealed_list(env.piggyback_sealed)
            }
            Some(peer_envelope::Body::OpaqueKe3(ke3)) => {
                if let Err(f) = self.establish.on_ke3(now, &ke3) {
                    return Err(self.fail(&f));
                }
                self.on_sealed_list(env.piggyback_sealed)
            }
            Some(peer_envelope::Body::Sealed(s)) => {
                let mut list = vec![s];
                list.extend(env.piggyback_sealed);
                self.on_sealed_list(list)
            }
            // The controller gave up (signaling hangups are enough before
            // anything was established).
            Some(peer_envelope::Body::Hangup(_)) => {
                // Counted as a failure since KE1 (the limiter does so too).
                if self.ke1_seen {
                    note(
                        &*self.audit,
                        audit::Event::AuthFailed {
                            session: session_hex(&self.id),
                            controller: self.peer.clone(),
                            kind: audit::FailKind::Abandoned,
                        },
                    );
                }
                Err(End::quiet(EndReason::NotAuthenticated))
            }
            _ => {
                tracing::debug!(
                    "session {:?}: unexpected message during authentication",
                    self.id
                );
                let f = Failure {
                    code: ErrorCode::AuthFailed,
                    kind: FailureKind::Protocol,
                    reason: "unexpected message",
                };
                Err(self.fail(&f))
            }
        }
    }

    fn withdraw_attempt(&self) {
        if let Some(id) = self.attempt {
            let pk = self.establish.controller_pk().to_bytes();
            self.limiter.withdraw(&pk, id);
        }
    }

    fn on_sealed_list(&mut self, list: Vec<Sealed>) -> Result<Option<Authenticated>, End> {
        let mut it = list.into_iter();
        while let Some(s) = it.next() {
            let mut counted = self.second_factor.as_mut().map(|inner| CountedCode {
                inner,
                limiter: &*self.limiter,
                code: &mut self.code,
            });
            let sf = counted.as_mut().map(|c| c as &mut dyn SecondFactor);
            match self.establish.on_sealed(Instant::now(), now_s(), &s, sf) {
                Ok(AgentProgress::NeedMore) => {}
                Ok(AgentProgress::Authenticated(a)) => {
                    let a = *a;
                    self.recheck_second_factor()?;
                    return Ok(Some(Authenticated {
                        offer: a.offer,
                        channel: a.channel,
                        pending: it.collect(),
                    }));
                }
                Err(f) => return Err(self.fail(&f)),
            }
        }
        Ok(None)
    }

    /// TOTP was off when the request was accepted; if it was turned on
    /// meanwhile, this login did not prove it (security review L3).
    fn recheck_second_factor(&self) -> Result<(), End> {
        // DEVICE has no second factor (design §3.4).
        if self.second_factor.is_some() || self.device_auth() {
            return Ok(());
        }
        match StoredSecondFactor::load(self.store.clone()) {
            Ok(None) => Ok(()),
            Ok(Some(_)) => Err(self.fail(&Failure {
                code: ErrorCode::AuthFailed,
                kind: FailureKind::SecondFactor,
                reason: "TOTP was turned on during the login",
            })),
            Err(e) => {
                tracing::error!("cannot read the TOTP settings: {e}");
                // A local fault: not the controller's failure (review
                // finding 5).
                self.withdraw_attempt();
                Err(End::new(EndReason::Error, ErrorCode::Internal))
            }
        }
    }

    // -- 3. + 4. WebRTC and streaming --------------------------------------

    async fn stream(&mut self, auth: Authenticated) -> End {
        let Authenticated {
            offer,
            mut channel,
            pending,
        } = auth;
        // Check 1: the sealed fingerprint is the one in the SDP.
        let Ok(claimed) = <[u8; 32]>::try_from(offer.dtls_fingerprint_sha256.as_slice()) else {
            return self.fingerprint_mismatch("sealed fingerprint is not 32 bytes");
        };
        match sdp_fingerprint(&offer.sdp) {
            Ok(in_sdp) if bool::from(in_sdp.ct_eq(&claimed)) => {}
            _ => return self.fingerprint_mismatch("offer fingerprint differs from its SDP"),
        }

        let mut cfg = TransportConfig::new(Role::Agent);
        cfg.udp_addrs = self.options.udp_addrs.clone();
        cfg.max_bitrate_bps = u64::from(self.options.max_kbps) * 1000;
        let mut turn_expires_at_s = None;
        if self.options.use_relay {
            let latest = self.latest_turn();
            turn_expires_at_s = latest.as_ref().map(|t| t.expires_at_s);
            cfg.ice_servers = latest.map(ice_servers).unwrap_or_default();
        }
        let start_kbps = u32::try_from(cfg.initial_bitrate_bps / 1000).unwrap_or(1000);
        let (peer, events) = match Peer::new(cfg).await {
            Ok(p) => p,
            Err(e) => {
                tracing::error!("session {:?}: transport: {e}", self.id);
                return End::new(EndReason::Error, ErrorCode::Internal);
            }
        };
        let peer = Arc::new(peer);
        let answer = match peer.accept_offer(&offer.sdp).await {
            Ok(a) => a,
            Err(_) => {
                // The error text may quote the SDP (addresses): not logged.
                tracing::warn!("session {:?}: offer rejected", self.id);
                let _ = peer.close().await;
                return End::new(EndReason::Error, ErrorCode::MalformedMessage);
            }
        };
        let fingerprint = match peer.local_fingerprint().await {
            Ok(f) => f,
            Err(e) => {
                tracing::error!("session {:?}: no local fingerprint: {e}", self.id);
                let _ = peer.close().await;
                return End::new(EndReason::Error, ErrorCode::Internal);
            }
        };
        if !self.send_sealed(
            &mut channel,
            sealed_payload::Body::Answer(SessionDescription {
                sdp: answer,
                dtls_fingerprint_sha256: fingerprint.to_vec(),
            }),
        ) {
            let _ = peer.close().await;
            return End::new(EndReason::Error, ErrorCode::Internal);
        }

        let displays = self.host.displays().unwrap_or_else(|e| {
            tracing::warn!("cannot list displays: {e}");
            Vec::new()
        });
        let primary = displays
            .iter()
            .find(|d| d.primary)
            .or(displays.first())
            .map_or(1, |d| d.display_id);
        self.host.inject(InputJob::Layout(displays.clone()));
        let mut live = Live {
            peer: peer.clone(),
            channel,
            claimed,
            verified: false,
            deadline: Instant::now() + self.options.connect_timeout,
            session: AgentSession::new(
                Instant::now(),
                displays,
                primary,
                vec![Permission::View, Permission::Input],
            ),
            limits: StreamLimits {
                max_kbps: self.options.max_kbps,
                start_kbps,
                max_height: NATIVE,
                quality: QualityMode::QualityAuto,
            },
            media: None,
            secure_desktop: false,
            early: Vec::new(),
            early_bytes: 0,
            path_log: PathLog::new(Instant::now()),
            dropped: LogLimit::default(),
            rate_cuts: LogLimit::default(),
            path_kind: None,
            restarts: RestartGate::default(),
            turn_expires_at_s,
            turn_refresh_sent: None,
            quality: None,
            interrupted_at: None,
            hurry: None,
        };
        for s in pending {
            if let Err(end) = self.on_live_sealed(&mut live, &s).await {
                live.media = None;
                let _ = peer.close().await;
                return end;
            }
        }
        let end = self.live_loop(&mut live, events).await;
        // Once connected the controller believes the control channel only;
        // without this it would wait for us in vain.
        if let (EndReason::Error, Some(code)) = (end.reason, end.code) {
            self.control_hangup(&mut live, code).await;
        }
        live.media = None;
        let _ = peer.close().await;
        end
    }

    fn latest_turn(&mut self) -> Option<TurnCredentials> {
        let (latest, keep) = take_latest_turn(self.turn.take(), &mut self.inbox);
        // Put the rest back in order: they are processed by the live loop.
        self.requeued = keep;
        latest
    }

    fn fingerprint_mismatch(&self, why: &str) -> End {
        tracing::warn!(
            "security: session {:?} from {}: {why}",
            self.id,
            self.controller_device
        );
        End::new(
            EndReason::FingerprintMismatch,
            ErrorCode::FingerprintMismatch,
        )
    }

    /// Seals and sends; false if sealing failed (the channel is unusable).
    fn send_sealed(&self, channel: &mut SealedChannel, body: sealed_payload::Body) -> bool {
        match channel.seal(body) {
            Ok(s) => {
                self.send(peer_envelope::Body::Sealed(s));
                true
            }
            Err(e) => {
                tracing::error!("session {:?}: seal: {e}", self.id);
                false
            }
        }
    }

    async fn on_live_sealed(&mut self, live: &mut Live, s: &Sealed) -> Result<(), End> {
        match live.channel.open(s) {
            Ok(sealed_payload::Body::IceCandidate(c)) => {
                let c = IceCandidate {
                    candidate: c.candidate,
                    sdp_mid: (!c.sdp_mid.is_empty()).then_some(c.sdp_mid),
                    sdp_mline_index: u16::try_from(c.sdp_mline_index).ok(),
                };
                if live.peer.add_remote_candidate(c).await.is_err() {
                    // Not the error text: it may contain the address.
                    tracing::debug!("session {:?}: candidate rejected", self.id);
                }
                Ok(())
            }
            Ok(sealed_payload::Body::IceEnd(_)) => Ok(()),
            Ok(sealed_payload::Body::IceRestart(d)) => self.on_ice_restart(live, d).await,
            Ok(_) => {
                tracing::warn!("session {:?}: unexpected sealed message", self.id);
                Err(End::new(EndReason::Error, ErrorCode::UnexpectedMessage))
            }
            // Once connected, signaling cannot end the session this way
            // (review of PR #68, finding 3): dropped, genuine ones still open.
            Err(f) if live.channel.tolerates_loss() => {
                if let Some(more) = live.dropped.check(Instant::now(), &f.to_string()) {
                    tracing::warn!(
                        "security: session {:?}: sealed message dropped: {f}{more}",
                        self.id
                    );
                }
                Ok(())
            }
            Err(f) => {
                tracing::warn!("session {:?}: {f}", self.id);
                Err(End::new(EndReason::Error, f.code))
            }
        }
    }

    /// Keeps the relay credentials of a running session fresh, so an ICE
    /// restart can allocate anew (design §5.2 step 3). The server sends the
    /// new ones to both sides; the controller cannot ask itself (its local
    /// IPC has no such message), so the agent does, at most every 30 s
    /// (the server allows 2 a minute per session).
    fn refresh_turn(&self, live: &mut Live, now: Instant) {
        let Some(expires) = live.turn_expires_at_s else {
            return;
        };
        if !live.verified
            || live
                .turn_refresh_sent
                .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(30))
        {
            return;
        }
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if expires.saturating_sub(now_s) > TURN_REFRESH_MARGIN.as_secs() {
            return;
        }
        live.turn_refresh_sent = Some(now);
        let body = signal_message::Body::TurnRefresh(TurnRefresh {
            session_id: self.id.as_bytes().to_vec(),
        });
        if let Err(e) = self.signal.send(body) {
            tracing::debug!(
                "session {:?}: cannot ask for relay credentials: {e}",
                self.id
            );
        }
    }

    /// The controller restarts ICE (design §5.3 step 3). It came sealed, so
    /// it is from this session's controller; it must still name the DTLS
    /// certificate the session started with.
    async fn on_ice_restart(&mut self, live: &mut Live, d: SessionDescription) -> Result<(), End> {
        if let Err(f) = check_description(&d) {
            tracing::warn!("session {:?}: ICE restart: {f}", self.id);
            return Err(End::new(EndReason::Error, f.code));
        }
        let sealed_ok = d.dtls_fingerprint_sha256.ct_eq(&live.claimed);
        let sdp_ok = match sdp_fingerprint(&d.sdp) {
            Ok(f) => f.ct_eq(&live.claimed),
            Err(_) => 0.into(),
        };
        if !bool::from(sealed_ok & sdp_ok) {
            return Err(self.fingerprint_mismatch("ICE restart names another certificate"));
        }
        if !live.verified {
            tracing::debug!(
                "session {:?}: ICE restart before connecting ignored",
                self.id
            );
            return Ok(());
        }
        if !live.restarts.allow(Instant::now()) {
            tracing::warn!("session {:?}: too many ICE restarts; one dropped", self.id);
            return Ok(());
        }
        // The controller may have noticed first (design §5.3 step 6).
        let actions = live.session.interrupt(Instant::now(), Cause::PeerRestart);
        if let Some(end) = self.run_actions(live, actions).await {
            return Err(end);
        }
        let answer = match live.peer.accept_ice_restart(&d.sdp).await {
            Ok(a) => a,
            Err(_) => {
                // The error text may quote the SDP (addresses): not logged.
                tracing::warn!("session {:?}: ICE restart offer rejected", self.id);
                return Ok(());
            }
        };
        live.session.restart_accepted();
        let fingerprint = match live.peer.local_fingerprint().await {
            Ok(f) => f,
            Err(_) => return Err(End::new(EndReason::Error, ErrorCode::Internal)),
        };
        tracing::info!("session {:?}: ICE restart answered", self.id);
        let body = sealed_payload::Body::Answer(SessionDescription {
            sdp: answer,
            dtls_fingerprint_sha256: fingerprint.to_vec(),
        });
        if !self.send_sealed(&mut live.channel, body) {
            return Err(End::new(EndReason::Error, ErrorCode::Internal));
        }
        Ok(())
    }

    async fn live_loop(&mut self, live: &mut Live, mut events: mpsc::Receiver<Event>) -> End {
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        for m in std::mem::take(&mut self.requeued) {
            if let Some(end) = self.on_live_message(live, m).await {
                return end;
            }
        }
        loop {
            tokio::select! {
                msg = self.inbox.recv() => {
                    let Some(msg) = msg else {
                        return End::new(EndReason::Shutdown, ErrorCode::EndedByLocalUser);
                    };
                    if let Some(end) = self.on_live_message(live, msg).await {
                        return end;
                    }
                }
                cmd = self.commands.recv() => {
                    if let Some(end) = self.on_command(live, cmd).await {
                        return end;
                    }
                }
                ev = events.recv() => {
                    let Some(ev) = ev else {
                        return End::quiet(EndReason::Lost);
                    };
                    if let Some(end) = self.on_event(live, ev).await {
                        return end;
                    }
                }
                out = next_media(&mut live.media) => {
                    if let Some(end) = self.on_media(live, out).await {
                        return end;
                    }
                }
                _ = tick.tick() => {
                    if let Some(end) = self.on_tick(live).await {
                        return end;
                    }
                }
            }
        }
    }

    async fn on_live_message(&mut self, live: &mut Live, msg: ToSession) -> Option<End> {
        match msg {
            ToSession::Envelope(env) => match env.body {
                Some(peer_envelope::Body::Sealed(s)) => {
                    let mut list = vec![s];
                    list.extend(env.piggyback_sealed);
                    for s in &list {
                        if let Err(end) = self.on_live_sealed(live, s).await {
                            return Some(end);
                        }
                    }
                    None
                }
                Some(peer_envelope::Body::Hangup(_)) if !live.verified => {
                    Some(End::quiet(EndReason::ControllerHangup))
                }
                Some(peer_envelope::Body::Hangup(_)) => {
                    // Over DTLS the controller says so itself; a hangup that
                    // only the signaling server relays could be forged.
                    tracing::debug!("session {:?}: signaling hangup ignored", self.id);
                    None
                }
                _ => {
                    tracing::debug!("session {:?}: unexpected envelope ignored", self.id);
                    None
                }
            },
            // Refreshed credentials (the controller's `TurnRefresh`): used
            // from the next ICE restart on (design §5.2 step 3).
            ToSession::Turn(t) => {
                if self.options.use_relay {
                    live.turn_expires_at_s = Some(t.expires_at_s);
                    if live.peer.set_ice_servers(&ice_servers(t)).await.is_err() {
                        tracing::warn!("session {:?}: new relay credentials not applied", self.id);
                    }
                }
                None
            }
        }
    }

    async fn on_command(&mut self, live: &mut Live, cmd: Option<Command>) -> Option<End> {
        match cmd {
            Some(Command::TakeOver { by_device, done }) => {
                self.take_over(live, &by_device).await;
                let _ = done.send(());
                Some(End::new(EndReason::TakenOver, ErrorCode::TakenOver))
            }
            Some(Command::EndByLocalUser) => {
                if self.shared.arbiter().release(self.id) {
                    self.host.inject(InputJob::ReleaseAll);
                }
                self.control_hangup(live, ErrorCode::EndedByLocalUser).await;
                Some(End::new(EndReason::LocalUser, ErrorCode::EndedByLocalUser))
            }
            Some(Command::Shutdown) | None => {
                self.control_hangup(live, ErrorCode::EndedByLocalUser).await;
                Some(End::new(EndReason::Shutdown, ErrorCode::EndedByLocalUser))
            }
            Some(Command::TrustAnswer(answer)) => self.finish_trust_ask(live, answer).await,
        }
    }

    /// A `TrustRequest` from the controller (design §3.3).
    async fn on_trust_request(&mut self, live: &mut Live, name: &str) -> Option<End> {
        let standing = Standing {
            password: !self.device_auth(),
            operating: live.session.has(Permission::Input)
                && self.shared.arbiter().holder() == Some(self.id),
        };
        match self.trust.on_request(name, standing) {
            Step::Answer(outcome, notice) => {
                if let Some(n) = notice {
                    let _ = self.manager.send(FromSession::TrustNotice(n)).await;
                }
                let acts = live.session.trust_answer(outcome);
                self.run_actions(live, acts).await
            }
            Step::Ask { name } => {
                // The controller must not answer for the person here:
                // close the injector's gate first (input already queued
                // there would still run, review of PR #72 H1), then stop
                // forwarding new input.
                let gate = self.host.input_gate().close();
                let acts = live.session.pause_input(true);
                if let Some(end) = self.run_actions(live, acts).await {
                    return Some(end);
                }
                self.trust_ask = Some(TrustAsk {
                    name: name.clone(),
                    deadline: Instant::now() + ASK_TIMEOUT,
                    _gate: gate,
                });
                let short_key = audit::hex(&self.trust.pk[..8]);
                let _ = self
                    .manager
                    .send(FromSession::TrustAsk {
                        session: self.id,
                        name,
                        short_key,
                    })
                    .await;
                None
            }
        }
    }

    /// The prompt was answered, timed out or could not be shown.
    async fn finish_trust_ask(&mut self, live: &mut Live, answer: Answer) -> Option<End> {
        let ask = self.trust_ask.take()?;
        if answer == Answer::Timeout {
            let _ = self
                .manager
                .send(FromSession::TrustAskDone { session: self.id })
                .await;
        }
        let outcome = self.trust.on_answer(&ask.name, answer);
        let mut acts = live.session.trust_answer(outcome);
        acts.extend(live.session.pause_input(false));
        self.run_actions(live, acts).await
    }

    /// Protocol §6.9 rule 4, the old session's part: release input, tell
    /// the controller who took over, hang up.
    async fn take_over(&mut self, live: &mut Live, by_device: &str) {
        if self.shared.arbiter().release(self.id) {
            self.host.inject(InputJob::ReleaseAll);
        }
        // Not active any more: no notice should name it.
        self.shared.peers().remove(&self.id);
        if live.verified {
            let notice = notice(NoticeKind::ControlTakenOver, Some(by_device));
            let _ = live.peer.send(notice.channel, &notice.data).await;
        }
        self.control_hangup(live, ErrorCode::TakenOver).await;
        // TODO(stage 3): void this session's recovery token (protocol §9.2).
    }

    async fn control_hangup(&mut self, live: &mut Live, code: ErrorCode) {
        if !live.verified {
            return;
        }
        for a in live.session.hangup(code.into()) {
            if let AgentAction::Send(o) = a {
                let _ = live.peer.send(o.channel, &o.data).await;
            }
        }
        // Give the data channel a moment to deliver before the close.
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    async fn on_event(&mut self, live: &mut Live, ev: Event) -> Option<End> {
        match ev {
            Event::LocalCandidate(c) => {
                let body = sealed_payload::Body::IceCandidate(SealedCandidate {
                    candidate: c.candidate,
                    sdp_mid: c.sdp_mid.unwrap_or_default(),
                    sdp_mline_index: u32::from(c.sdp_mline_index.unwrap_or(0)),
                });
                if !self.send_sealed(&mut live.channel, body) {
                    return Some(End::new(EndReason::Error, ErrorCode::Internal));
                }
                None
            }
            Event::GatheringComplete => {
                let body = sealed_payload::Body::IceEnd(IceEndOfCandidates {});
                if !self.send_sealed(&mut live.channel, body) {
                    return Some(End::new(EndReason::Error, ErrorCode::Internal));
                }
                None
            }
            Event::Connected if !live.verified => {
                // Check 3: the certificate is the one the sealed message named.
                match live.peer.verify_remote_fingerprint(&live.claimed).await {
                    Ok(()) => {
                        live.verified = true;
                        // Signaling may lose messages from now on
                        // (recovery design §5, review of PR #68).
                        live.channel.tolerate_loss();
                        tracing::info!(
                            "session {:?}: connected to {}, DTLS fingerprint verified",
                            self.id,
                            self.controller_device
                        );
                        // Data that overtook the `Connected` event (review L4).
                        for (channel, data) in std::mem::take(&mut live.early) {
                            if let Some(end) = self.on_data(live, channel, data).await {
                                return Some(end);
                            }
                        }
                        None
                    }
                    Err(_) => Some(self.fingerprint_mismatch("DTLS certificate does not match")),
                }
            }
            // The end of an ICE restart (design §12.12); not if the next one
            // already began. The DTLS session is still the verified one.
            Event::Connected => {
                if !live.peer.has_path().await {
                    return None;
                }
                let actions = live.session.reconnected(Instant::now());
                self.run_actions(live, actions).await
            }
            // Nothing from the data channels is processed before the
            // fingerprint checked out; a little is kept for afterwards.
            Event::Data { channel, data } if !live.verified => {
                live.early_bytes += data.len();
                if live.early.len() < EARLY_MAX_MESSAGES && live.early_bytes <= EARLY_MAX_BYTES {
                    live.early.push((channel, data));
                }
                None
            }
            Event::Data { channel, data } => self.on_data(live, channel, data).await,
            Event::KeyframeRequested => {
                if let Some(m) = &live.media {
                    m.request_keyframe();
                }
                None
            }
            // A connected session waits for the controller's ICE restart
            // (design §5.1); one that never connected is over.
            // Not started yet: nothing to recover (finding 4).
            Event::Failed if live.verified && live.session.is_started() => {
                let actions = live.session.interrupt(Instant::now(), Cause::IceFailed);
                self.run_actions(live, actions).await
            }
            Event::Failed | Event::Closed => Some(End::quiet(EndReason::Lost)),
            // ICE may recover; the session decides (design §13.3).
            Event::Disconnected => {
                tracing::debug!("session {:?}: ICE disconnected", self.id);
                None
            }
            _ => None,
        }
    }

    async fn on_data(&mut self, live: &mut Live, channel: Channel, data: Vec<u8>) -> Option<End> {
        let r = match channel {
            Channel::Control => live.session.on_control(Instant::now(), &data),
            Channel::Input => live.session.on_input(Instant::now(), &data),
            _ => return None,
        };
        match r {
            Ok(actions) => self.run_actions(live, actions).await,
            Err(e) => {
                tracing::debug!("session {:?}: {channel:?} message dropped: {e}", self.id);
                None
            }
        }
    }

    async fn on_media(&mut self, live: &mut Live, out: Option<MediaEvent>) -> Option<End> {
        match out {
            Some(MediaEvent::Video(f)) => {
                if let Err(e) = live.peer.send_video(&f.data, f.duration).await {
                    tracing::debug!("send video: {e}");
                }
            }
            Some(MediaEvent::CursorShape(s)) => {
                if let Some(o) =
                    live.session
                        .cursor_shape(s.width, s.height, s.hotspot, s.rgba.to_vec())
                {
                    let _ = live.peer.send(o.channel, &o.data).await;
                }
            }
            Some(MediaEvent::CursorPos(p)) => {
                let o = live
                    .session
                    .cursor_position(p.display_id, p.x, p.y, p.visible);
                let _ = live.peer.send(o.channel, &o.data).await;
            }
            Some(MediaEvent::Desktop(DesktopState::Secure)) => {
                live.secure_desktop = true;
                if let Some(o) = live.session.secure_desktop(Instant::now()) {
                    let _ = live.peer.send(o.channel, &o.data).await;
                }
            }
            Some(MediaEvent::Desktop(DesktopState::Available)) => {
                live.secure_desktop = false;
                live.session.desktop_available();
            }
            None => {
                tracing::error!("session {:?}: capture stopped", self.id);
                return Some(End::new(EndReason::Error, ErrorCode::Internal));
            }
        }
        None
    }

    async fn on_tick(&mut self, live: &mut Live) -> Option<End> {
        let now = Instant::now();
        if !live.verified && now >= live.deadline {
            tracing::info!("session {:?}: WebRTC did not connect in time", self.id);
            return Some(End::new(
                EndReason::ConnectTimeout,
                ErrorCode::ConnectTimeout,
            ));
        }
        let mut actions = match live.peer.traffic().await {
            Some(t) => live.session.on_traffic(now, t.bytes, t.checks),
            None => Vec::new(),
        };
        actions.extend(live.session.tick(now));
        if let Some(end) = self.run_actions(live, actions).await {
            return Some(end);
        }
        if self.trust_ask.as_ref().is_some_and(|a| now >= a.deadline)
            && let Some(end) = self.finish_trust_ask(live, Answer::Timeout).await
        {
            return Some(end);
        }
        if live.secure_desktop
            && let Some(o) = live.session.secure_desktop(now)
        {
            let _ = live.peer.send(o.channel, &o.data).await;
        }
        self.log_rate_cuts(live, now);
        if let Some(m) = &live.media {
            let bwe = live.peer.bandwidth_estimate_bps() / 1000;
            m.update_bandwidth(now, u32::try_from(bwe).unwrap_or(u32::MAX));
        }
        self.refresh_turn(live, now);
        if live.verified && live.session.path_report_due(now) {
            let id = format!("{:?}", self.id);
            report_path(&id, live, now).await;
        }
        None
    }

    fn log_rate_cuts(&self, live: &mut Live, now: Instant) {
        for c in live.peer.take_rate_cuts() {
            let Some(more) = live.rate_cuts.check(now, &c.reason.to_string()) else {
                continue;
            };
            let took = c.took_ms.map_or(String::new(), |t| format!(", {t} ms"));
            tracing::info!(
                "session {:?}: send rate {} -> {} kbit/s ({}{took}){more}",
                self.id,
                c.from_kbps,
                c.to_kbps,
                c.reason
            );
        }
    }

    /// Executes session actions; `Some` ends the session.
    async fn run_actions(&mut self, live: &mut Live, actions: Vec<AgentAction>) -> Option<End> {
        for a in actions {
            match a {
                AgentAction::Send(o) => {
                    let _ = live.peer.send(o.channel, &o.data).await;
                }
                AgentAction::Inject(cmd) => {
                    let verdict =
                        self.shared
                            .arbiter()
                            .on_remote_input(self.id, &cmd, Instant::now());
                    match verdict {
                        Verdict::Inject { release_first } => {
                            if release_first {
                                self.host.inject(InputJob::ReleaseAll);
                            }
                            self.shared.note_input(self.id);
                            self.host.inject(InputJob::Cmd(cmd));
                        }
                        Verdict::Drop {
                            refusal,
                            notify: true,
                        } => {
                            let o = match refusal {
                                Refusal::HeldBy(other) => {
                                    let who = self.shared.peers().get(&other).cloned();
                                    notice(NoticeKind::InputHeldByOther, who.as_deref())
                                }
                                Refusal::LocalInput => notice(NoticeKind::LocalInputActive, None),
                                // Never notified: the session is being replaced.
                                Refusal::Revoked => continue,
                            };
                            let _ = live.peer.send(o.channel, &o.data).await;
                        }
                        Verdict::Drop { .. } => {}
                    }
                }
                AgentAction::ReleaseAll => {
                    if self.shared.arbiter().on_release_all(self.id) {
                        self.host.inject(InputJob::ReleaseAll);
                    }
                }
                AgentAction::Started { display_id } => {
                    live.media = Some(self.host.pipeline.subscribe(
                        display_id,
                        live.limits,
                        Instant::now(),
                    ));
                    tracing::info!("session {:?}: streaming display #{display_id}", self.id);
                }
                AgentAction::Interrupted(cause) => {
                    // Design §5.3 step 1: no capture or encoding for a path
                    // that is down; the session itself stays.
                    live.media = None;
                    live.interrupted_at = Some(Instant::now());
                    // The restart comes over signaling, which may have
                    // broken too (design §12.4).
                    self.signal.probe();
                    live.hurry = Some(self.signal.hurry());
                    tracing::info!(
                        "session {:?}: connection interrupted ({cause}; {}; {})",
                        self.id,
                        live.session.silence(Instant::now()),
                        live.path_log.latest()
                    );
                    let _ = self
                        .manager
                        .send(FromSession::Recovering {
                            session: self.id,
                            on: true,
                        })
                        .await;
                }
                AgentAction::Resumed => {
                    let path = live.peer.path().await.map(|p| (p.path, p.relay_region));
                    // Not known: rather too slow for a moment.
                    let other = path.is_none() || path != live.path_kind;
                    live.path_kind = path;
                    live.peer.path_restarted(other);
                    let display_id = live.session.active_display();
                    let m = self
                        .host
                        .pipeline
                        .subscribe(display_id, live.limits, Instant::now());
                    if let Some((mode, kbps)) = live.quality {
                        m.set_quality(mode, kbps);
                    }
                    let bwe = live.peer.bandwidth_estimate_bps() / 1000;
                    m.update_bandwidth(Instant::now(), u32::try_from(bwe).unwrap_or(u32::MAX));
                    m.request_keyframe();
                    live.media = Some(m);
                    live.hurry = None;
                    let after = live.interrupted_at.take().map(|t| t.elapsed());
                    tracing::info!(
                        "session {:?}: connection back after {:.1} s",
                        self.id,
                        after.unwrap_or_default().as_secs_f64()
                    );
                    let _ = self
                        .manager
                        .send(FromSession::Recovering {
                            session: self.id,
                            on: false,
                        })
                        .await;
                }
                AgentAction::SelectDisplay(id) => {
                    if let Some(m) = &live.media {
                        m.select_display(id);
                    }
                }
                AgentAction::Quality(q) => {
                    let mode = QualityMode::try_from(q.mode).unwrap_or(QualityMode::QualityAuto);
                    live.quality = Some((mode, q.max_bitrate_kbps));
                    if let Some(m) = &live.media {
                        m.set_quality(mode, q.max_bitrate_kbps);
                    }
                }
                AgentAction::TrustRequest { name } => {
                    if let Some(end) = Box::pin(self.on_trust_request(live, &name)).await {
                        return Some(end);
                    }
                }
                AgentAction::TrustRemoveSelf => {
                    let outcome = self.trust.remove_self();
                    let acts = live.session.trust_answer(outcome);
                    if let Some(end) = Box::pin(self.run_actions(live, acts)).await {
                        return Some(end);
                    }
                }
                AgentAction::SessionLost => return Some(End::quiet(EndReason::Lost)),
                AgentAction::Hangup { .. } => return Some(End::quiet(EndReason::ControllerHangup)),
            }
        }
        None
    }
}

/// Design §4.3: our path, the session RTT, the loss the controller reports
/// and our send-rate estimate. A free function: the task must stay `Send`.
async fn report_path(id: &str, live: &mut Live, now: Instant) {
    let stats = live.peer.link_stats().await;
    let Some(path) = stats.path else {
        return;
    };
    live.path_kind = Some((path.path, path.relay_region.clone()));
    let rtt = live
        .session
        .rtt()
        .or(path.rtt_ms.map(|ms| Duration::from_millis(ms.into())));
    let report = PathReport {
        path: path.path as i32,
        relay_region: path.relay_region,
        rtt_ms: rtt.map_or(0, |d| u32::try_from(d.as_millis()).unwrap_or(u32::MAX)),
        loss_permille: stats.remote_loss_permille.unwrap_or(0),
        bitrate_kbps: u32::try_from(live.peer.bandwidth_estimate_bps() / 1000).unwrap_or(u32::MAX),
    };
    let shown = combined_path(&report, live.session.peer_path());
    let mut logged = report.clone();
    (logged.path, logged.relay_region) = (shown.0 as i32, shown.1);
    for line in live.path_log.record(now, &logged, &path.candidates) {
        // Whether the path is long or packets queue on it.
        let packets = match (&line, stats.packet_times) {
            (PathLogLine::Summary { .. }, Some(t)) => format!(
                ", packets there and back {} ms, quickest {} ms",
                t.latest_ms, t.quickest_ms
            ),
            _ => String::new(),
        };
        tracing::info!("session {id}: {line}{packets}");
    }
    let o = live.session.path_report(report);
    let _ = live.peer.send(o.channel, &o.data).await;
}

/// A session once WebRTC is being set up.
struct Live {
    peer: Arc<Peer>,
    channel: SealedChannel,
    /// The controller's DTLS fingerprint from the sealed `Offer`.
    claimed: [u8; 32],
    /// DTLS is up and the certificate matched `claimed`.
    verified: bool,
    deadline: Instant,
    session: AgentSession,
    limits: StreamLimits,
    media: Option<Subscription>,
    secure_desktop: bool,
    /// Data-channel messages received before `verified`.
    early: Vec<(Channel, Vec<u8>)>,
    early_bytes: usize,
    path_log: PathLog,
    /// For the warnings about sealed messages that do not open.
    dropped: LogLimit,
    /// For the steps down of the send rate, one line per reason.
    rate_cuts: LogLimit,
    /// Our path when it was last looked at: type and relay region.
    path_kind: Option<(PathType, String)>,
    /// ICE restarts accepted in the last minute (design §5.3).
    restarts: RestartGate,
    /// When the relay credentials in use expire (UTC seconds).
    turn_expires_at_s: Option<u64>,
    turn_refresh_sent: Option<Instant>,
    /// The controller's latest quality choice, kept for a resumed stream.
    quality: Option<(QualityMode, u32)>,
    interrupted_at: Option<Instant>,
    /// While recovering: signaling reconnects faster (recovery design §13.5).
    hurry: Option<Hurry>,
}

const EARLY_MAX_MESSAGES: usize = 16;
const EARLY_MAX_BYTES: usize = 64 * 1024;

async fn next_media(media: &mut Option<Subscription>) -> Option<MediaEvent> {
    match media {
        Some(m) => m.next().await,
        None => std::future::pending().await,
    }
}

fn notice(kind: NoticeKind, peer: Option<&str>) -> Outgoing {
    let mut args = HashMap::new();
    if let Some(p) = peer {
        args.insert("peer".to_owned(), p.to_owned());
    }
    Outgoing::new(
        Channel::Control,
        &ControlMessage {
            body: Some(control_message::Body::Notice(Notice {
                level: NoticeLevel::NoticeWarning as i32,
                kind: kind as i32,
                args,
            })),
        },
    )
}

/// The newest TURN credentials: those kept while authenticating, replaced
/// by any still queued in `inbox`. Other queued messages are returned in
/// order.
fn take_latest_turn(
    kept: Option<TurnCredentials>,
    inbox: &mut mpsc::Receiver<ToSession>,
) -> (Option<TurnCredentials>, Vec<ToSession>) {
    let mut latest = kept;
    let mut rest = Vec::new();
    while let Ok(m) = inbox.try_recv() {
        match m {
            ToSession::Turn(t) => latest = Some(t),
            other => rest.push(other),
        }
    }
    (latest, rest)
}

fn ice_servers(t: TurnCredentials) -> Vec<IceServer> {
    t.servers
        .into_iter()
        .map(|s| IceServer {
            region: rapport_session::path::checked_region(s.region),
            urls: s.urls,
            username: t.username.clone(),
            credential: t.password.clone(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn creds(expires_at_s: u64) -> TurnCredentials {
        TurnCredentials {
            expires_at_s,
            ..Default::default()
        }
    }

    #[test]
    fn credentials_kept_while_authenticating_are_used() {
        // The signaling server sends them at ConnectAccept; authentication
        // takes them off the queue long before WebRTC starts.
        let (_tx, mut rx) = mpsc::channel(4);
        let (latest, rest) = take_latest_turn(Some(creds(1)), &mut rx);
        assert_eq!(latest.map(|t| t.expires_at_s), Some(1));
        assert!(rest.is_empty());
    }

    #[test]
    fn queued_credentials_replace_kept_ones_and_other_messages_stay_in_order() {
        let (tx, mut rx) = mpsc::channel(4);
        tx.try_send(ToSession::Envelope(PeerEnvelope::default()))
            .expect("queue has room");
        tx.try_send(ToSession::Turn(creds(2)))
            .expect("queue has room");
        tx.try_send(ToSession::Envelope(PeerEnvelope {
            session_id: vec![7],
            ..Default::default()
        }))
        .expect("queue has room");
        let (latest, rest) = take_latest_turn(Some(creds(1)), &mut rx);
        assert_eq!(latest.map(|t| t.expires_at_s), Some(2));
        assert_eq!(rest.len(), 2);
        assert!(matches!(&rest[1], ToSession::Envelope(e) if e.session_id == vec![7]));
    }

    #[test]
    fn no_credentials_at_all() {
        let (_tx, mut rx) = mpsc::channel(1);
        let (latest, rest) = take_latest_turn(None, &mut rx);
        assert!(latest.is_none());
        assert!(rest.is_empty());
    }
}
