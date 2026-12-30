//! Signaling client (`docs/protocol.md` §3.1, §4; `docs/stage2-agent-design.md` §5).
//!
//! One task keeps the agent online: connect, `ServerHello`/`ClientHello`,
//! register or log in, heartbeat, and reconnect with backoff. Messages for
//! sessions come out as [`SignalEvent`]s; [`SignalHandle::send`] puts
//! messages on the wire while online and fails fast otherwise (nothing is
//! queued for a later connection, where it would arrive stale).

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use prost::Message as _;
use rapport_crypto::IdentityKey;
use rapport_crypto::identity::{sign_login, sign_register};
use rapport_protocol::MAX_MESSAGE_BYTES;
use rapport_protocol::device_id::DeviceId;
use rapport_protocol::invite::InviteCode;
use rapport_protocol::v1::{
    ClientHello, ErrorCode, Heartbeat, Login, PeerEnvelope, Presence, Register, SignalMessage,
    TurnCredentials, VersionInfo, peer_envelope, signal_message::Body,
};
use rapport_session::log_limit::LogLimit;
use thiserror::Error;
use tokio::sync::{Notify, mpsc, watch};
use tokio_tungstenite::tungstenite::Message;

use super::backoff::{self, Backoff};
use super::connect::{Ws, open_first};
use super::urgency::{Hurry, Urgency};
use super::url::Endpoint;

pub const SUBPROTOCOL: &str = "rapport.v1";
/// Clock skew above this is shown to the user (`docs/protocol.md` §4.1).
pub const CLOCK_SKEW_WARN_S: i64 = 5 * 60;
const DEFAULT_HEARTBEAT_S: u32 = 30;
const OUTGOING_QUEUE: usize = 256;

/// Where the device ID is kept (`state.toml` in the agent).
pub trait DeviceIdStore: Send + Sync {
    fn device_id(&self) -> Option<String>;
    fn set_device_id(&self, id: Option<String>) -> std::io::Result<()>;
}

/// Where the invite code for a first registration comes from (`--invite`,
/// `invite_code` in `agent.toml`; ADR 0004). Asked again before every
/// registration, so a code added later is picked up without a restart.
pub trait InviteSource: Send + Sync + std::fmt::Debug {
    fn invite_code(&self) -> Option<InviteCode>;
    /// A registration that sent `code` succeeded: it is used up.
    fn used(&self, code: &InviteCode);
    /// The server refused `code` (`INVITE_INVALID`): do not offer it again.
    fn rejected(&self, code: &InviteCode);
}

/// No invite code (tests against open servers).
#[cfg(test)]
#[derive(Debug)]
pub struct NoInvite;

#[cfg(test)]
impl InviteSource for NoInvite {
    fn invite_code(&self) -> Option<InviteCode> {
        None
    }
    fn used(&self, _: &InviteCode) {}
    fn rejected(&self, _: &InviteCode) {}
}

#[derive(Debug, Clone)]
pub struct Timing {
    pub connect: Duration,
    /// For `ServerHello` and for the answer to `Register`/`Login`.
    pub handshake: Duration,
    /// A connection that stayed up this long resets the backoff.
    pub stable_after: Duration,
    /// Retry interval after `UPGRADE_REQUIRED` / `PROTOCOL_UNSUPPORTED`,
    /// and after `INVITE_REQUIRED` / `INVITE_INVALID` (ADR 0004).
    pub upgrade_retry: Duration,
    /// While waiting for an invite code: how often to look for a new one.
    pub invite_poll: Duration,
    /// A session message goes out and the server was silent for this long:
    /// check the connection with a heartbeat of its own (recovery design
    /// §12.4).
    pub quiet_before_probe: Duration,
    /// The server must send something this soon after such a heartbeat.
    pub probe_answer: Duration,
    /// While a session waits for signaling (recovery design §13.5), instead
    /// of `connect` and `handshake`.
    pub urgent_connect: Duration,
    /// Then the second address is tried when the first took this long.
    pub second_after: Duration,
    /// Then the pause after a failure, always the same.
    pub urgent_retry: Duration,
    /// Then the least time between the starts of two tries that reached a
    /// server: it accepts 60 new connections a minute from one address.
    pub urgent_spacing: Duration,
    /// How long after its connection opened an unanswered login may still
    /// take effect: the server waits 10 s for one, and its notice to the
    /// connection it replaces needs a moment.
    pub late_login: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            handshake: Duration::from_secs(10),
            stable_after: Duration::from_secs(60),
            upgrade_retry: Duration::from_secs(30 * 60),
            invite_poll: Duration::from_secs(10),
            quiet_before_probe: Duration::from_secs(5),
            probe_answer: Duration::from_secs(4),
            urgent_connect: Duration::from_secs(4),
            second_after: Duration::from_secs(1),
            urgent_retry: Duration::from_secs(1),
            urgent_spacing: Duration::from_secs(4),
            late_login: Duration::from_secs(12),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub endpoints: Vec<Endpoint>,
    pub version: VersionInfo,
    pub locale: String,
    pub timing: Timing,
    pub invite: Arc<dyn InviteSource>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Connecting,
    Online { device_id: String },
    Offline(OfflineReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflineReason {
    /// Will reconnect on its own.
    Disconnected,
    /// The server revoked this device; no more reconnects.
    Revoked,
    /// This version is too old for the server; retried rarely.
    UpgradeRequired,
    /// Registering needs an invite code and none was given.
    InviteRequired,
    /// The invite code was unknown, expired or used up.
    InviteInvalid,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SignalEvent {
    Envelope(PeerEnvelope),
    TurnCredentials(TurnCredentials),
    Presence(Presence),
    /// An `Error` about one session (it carries a `session_id`).
    SessionError(rapport_protocol::v1::Error),
    /// Local clock minus server clock, when beyond [`CLOCK_SKEW_WARN_S`].
    ClockSkew {
        seconds: i64,
    },
    /// The server assigned an ID (first registration, or again after it
    /// forgot this device).
    DeviceIdAssigned {
        previous: Option<String>,
        device_id: String,
    },
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SendError {
    #[error("not connected to the signaling server")]
    Offline,
    #[error("signaling send queue is full")]
    Full,
}

#[derive(Debug, Clone)]
pub struct SignalHandle {
    out: mpsc::Sender<Body>,
    status: watch::Receiver<Status>,
    probe: Arc<Notify>,
    urgency: Arc<Urgency>,
}

impl SignalHandle {
    pub fn send(&self, body: Body) -> Result<(), SendError> {
        // Also when it fails for being offline: the sender will try again.
        if matches!(&body, Body::Peer(e) if matches!(e.body, Some(peer_envelope::Body::Sealed(_))))
        {
            self.urgency.relayed();
        }
        if !matches!(*self.status.borrow(), Status::Online { .. }) {
            return Err(SendError::Offline);
        }
        self.out.try_send(body).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => SendError::Full,
            mpsc::error::TrySendError::Closed(_) => SendError::Offline,
        })
    }

    /// A session lost its connection: checks now whether the server still
    /// answers, instead of at the next heartbeats, and reconnects if not.
    pub fn probe(&self) {
        self.probe.notify_one();
    }

    /// A session is recovering and needs signaling for it: until the
    /// result is dropped, connects faster (recovery design §13.5).
    pub fn hurry(&self) -> Hurry {
        Hurry::new(&self.urgency)
    }

    pub fn status(&self) -> watch::Receiver<Status> {
        self.status.clone()
    }
}

/// Starts the client. It runs until every [`SignalHandle`] is dropped, the
/// event receiver is dropped, or the device is revoked.
pub fn spawn(
    cfg: ClientConfig,
    key: Arc<IdentityKey>,
    ids: Arc<dyn DeviceIdStore>,
    events: mpsc::Sender<SignalEvent>,
) -> (SignalHandle, tokio::task::JoinHandle<()>) {
    let (out_tx, out_rx) = mpsc::channel(OUTGOING_QUEUE);
    let (status_tx, status_rx) = watch::channel(Status::Connecting);
    let probe = Arc::new(Notify::new());
    let urgency = Arc::new(Urgency::new());
    let client = Client {
        cfg,
        key,
        ids,
        events,
        out: out_rx,
        status: status_tx,
        probe: probe.clone(),
        urgency: urgency.clone(),
        previous_id: None,
        sent_invite: None,
        login_unanswered: false,
        late_login_until: None,
        repeated: LogLimit::default(),
    };
    let task = tokio::spawn(client.run());
    (
        SignalHandle {
            out: out_tx,
            status: status_rx,
            probe,
            urgency,
        },
        task,
    )
}

/// How one connection attempt ended.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// Never got online; the reason is logged where it happened.
    Failed,
    /// Was online for this long.
    Ended {
        online_for: Duration,
        why: String,
    },
    /// Login said the device is unknown: register again.
    Reregister,
    Revoked,
    UpgradeRequired,
    /// Registration refused for want of a usable invite code.
    Invite(OfflineReason),
    /// Another connection logged in with this device key.
    Replaced {
        online_for: Duration,
    },
    Shutdown,
}

/// Why the handshake did not end online.
enum HandshakeError {
    /// Retried like a connection that did not open.
    Failed(String),
    Ended(Outcome),
}

/// One try to get online.
struct Try {
    outcome: Outcome,
    /// The address used, or the last one tried.
    endpoint: usize,
    started: tokio::time::Instant,
    reached_server: bool,
}

/// What to wait for before the next try.
enum Pause {
    None,
    /// However urgent it is.
    Fixed(Duration),
    /// This long, or less once a session waits for signaling; `None`: one
    /// already does.
    Retry(Option<Duration>),
}

struct Client {
    cfg: ClientConfig,
    key: Arc<IdentityKey>,
    ids: Arc<dyn DeviceIdStore>,
    events: mpsc::Sender<SignalEvent>,
    out: mpsc::Receiver<Body>,
    status: watch::Sender<Status>,
    probe: Arc<Notify>,
    urgency: Arc<Urgency>,
    /// The ID before a forced re-registration, to report a change.
    previous_id: Option<String>,
    /// The invite code the last `Register` carried.
    sent_invite: Option<InviteCode>,
    /// A `Login` or `Register` went out and no answer came yet.
    login_unanswered: bool,
    /// Until then, a login that we gave up may still arrive at the server
    /// and end the connection we made after it.
    late_login_until: Option<tokio::time::Instant>,
    /// Attempts that fail the same way while a session waits.
    repeated: LogLimit,
}

impl Client {
    async fn run(mut self) {
        if self.cfg.endpoints.is_empty() {
            tracing::warn!("no signaling address configured (signal_urls in agent.toml)");
            self.status
                .send_replace(Status::Offline(OfflineReason::Disconnected));
            self.wait_for_shutdown(None).await;
            return;
        }
        let mut backoff = Backoff::default();
        let mut idx = 0;
        let mut reregistered = false;
        loop {
            self.status.send_replace(Status::Connecting);
            let tried = self.connect_once(idx).await;
            let ep = self.cfg.endpoints[tried.endpoint].clone();
            // Drop whatever was queued for the connection that just ended.
            while self.out.try_recv().is_ok() {}
            let pause = match tried.outcome {
                Outcome::Shutdown => return,
                Outcome::Revoked => {
                    tracing::error!("signaling: this device was revoked; not reconnecting");
                    self.status
                        .send_replace(Status::Offline(OfflineReason::Revoked));
                    self.wait_for_shutdown(None).await;
                    return;
                }
                Outcome::UpgradeRequired => {
                    tracing::warn!("signaling: {ep} requires a newer version");
                    self.status
                        .send_replace(Status::Offline(OfflineReason::UpgradeRequired));
                    Pause::Fixed(self.cfg.timing.upgrade_retry)
                }
                Outcome::Invite(reason) => {
                    // Not retried with the same input (§4.2): a new code
                    // (or `allow-key` on the server, checked rarely) is
                    // needed first.
                    tracing::warn!(
                        "signaling: {ep} refused the registration: {}",
                        if reason == OfflineReason::InviteRequired {
                            "an invite code is required (--invite, or invite_code in agent.toml)"
                        } else {
                            "the invite code is not valid, expired or used up"
                        }
                    );
                    self.status.send_replace(Status::Offline(reason));
                    let sent = self.sent_invite.take();
                    if let Some(code) = &sent
                        && reason == OfflineReason::InviteInvalid
                    {
                        self.cfg.invite.rejected(code);
                    }
                    if !self.wait_for_new_invite(sent).await {
                        return;
                    }
                    Pause::None
                }
                Outcome::Reregister => {
                    tracing::warn!("signaling: {ep} does not know this device; registering again");
                    self.previous_id = self.ids.device_id();
                    if let Err(e) = self.ids.set_device_id(None) {
                        tracing::error!("cannot clear the device ID: {e}");
                    }
                    // Straight away the first time; a second refusal in a
                    // row backs off like any other failure.
                    let again = reregistered;
                    reregistered = true;
                    if again {
                        Pause::Fixed(backoff.next(backoff::random_u32()))
                    } else {
                        Pause::None
                    }
                }
                Outcome::Replaced { online_for }
                    if self
                        .late_login_until
                        .take()
                        .is_some_and(|t| tokio::time::Instant::now() < t) =>
                {
                    // Once only: if it was another computer after all, the
                    // next time counts.
                    tracing::info!(
                        "signaling: disconnected from {ep} after {} s: replaced, probably by our own late login",
                        online_for.as_secs()
                    );
                    self.status
                        .send_replace(Status::Offline(OfflineReason::Disconnected));
                    idx = 0;
                    Pause::Retry(Some(backoff.next(backoff::random_u32())))
                }
                Outcome::Replaced { .. } => {
                    tracing::warn!("signaling: another connection logged in with this device key");
                    self.status
                        .send_replace(Status::Offline(OfflineReason::Disconnected));
                    Pause::Fixed(backoff::jitter(backoff::MAX, backoff::random_u32()))
                }
                Outcome::Failed => {
                    self.status
                        .send_replace(Status::Offline(OfflineReason::Disconnected));
                    idx = (tried.endpoint + 1) % self.cfg.endpoints.len();
                    if self.urgency.is_urgent() {
                        // The ordinary backoff does not grow meanwhile.
                        Pause::Retry(None)
                    } else if idx == 0 {
                        Pause::Retry(Some(backoff.next(backoff::random_u32())))
                    } else {
                        // Try every address once before waiting.
                        Pause::None
                    }
                }
                Outcome::Ended { online_for, why } => {
                    tracing::info!(
                        "signaling: disconnected from {ep} after {} s: {why}",
                        online_for.as_secs()
                    );
                    self.status
                        .send_replace(Status::Offline(OfflineReason::Disconnected));
                    reregistered = false;
                    if online_for >= self.cfg.timing.stable_after {
                        backoff.reset();
                    }
                    idx = 0;
                    Pause::Retry(Some(backoff.next(backoff::random_u32())))
                }
            };
            let go_on = match pause {
                Pause::None => true,
                Pause::Fixed(d) => self.wait_for_shutdown(Some(d)).await,
                Pause::Retry(d) => {
                    let spaced = tried
                        .reached_server
                        .then(|| tried.started + self.cfg.timing.urgent_spacing);
                    self.wait_to_retry(d, spaced).await
                }
            };
            if !go_on {
                return;
            }
        }
    }

    /// Discards outgoing messages until `delay` passes (`true`) or every
    /// handle is dropped (`false`). `None` waits for the latter only.
    async fn wait_for_shutdown(&mut self, delay: Option<Duration>) -> bool {
        let sleep = async {
            match delay {
                Some(d) => tokio::time::sleep(d).await,
                None => std::future::pending().await,
            }
        };
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                () = &mut sleep => return true,
                msg = self.out.recv() => if msg.is_none() { return false },
            }
        }
    }

    /// Like [`wait_for_shutdown`](Self::wait_for_shutdown), but no longer
    /// than `urgent_retry` once a session waits for signaling, though not
    /// before `spaced`.
    async fn wait_to_retry(
        &mut self,
        delay: Option<Duration>,
        spaced: Option<tokio::time::Instant>,
    ) -> bool {
        let now = tokio::time::Instant::now();
        let mut hurried = now + self.cfg.timing.urgent_retry;
        if let Some(t) = spaced {
            hurried = hurried.max(t);
        }
        let mut until = delay.map_or(hurried, |d| now + d);
        loop {
            if self.urgency.is_urgent() {
                until = until.min(hurried);
            }
            tokio::select! {
                () = tokio::time::sleep_until(until) => return true,
                () = self.urgency.changed() => {}
                msg = self.out.recv() => if msg.is_none() { return false },
            }
        }
    }

    /// Waits `upgrade_retry`, or less once the invite source yields a code
    /// other than `sent`. `false` when every handle is dropped.
    async fn wait_for_new_invite(&mut self, sent: Option<InviteCode>) -> bool {
        let until = Instant::now() + self.cfg.timing.upgrade_retry;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return true;
            }
            if !self
                .wait_for_shutdown(Some(left.min(self.cfg.timing.invite_poll)))
                .await
            {
                return false;
            }
            let now = self.cfg.invite.invite_code();
            if now.is_some() && now != sent {
                tracing::info!("signaling: a new invite code was given; registering");
                return true;
            }
        }
    }

    async fn emit(&self, ev: SignalEvent) -> bool {
        self.events.send(ev).await.is_ok()
    }

    /// Connects to `endpoints[first]`, or in a hurry to the first of two
    /// that opens, and stays online until that connection ends.
    async fn connect_once(&mut self, first: usize) -> Try {
        let opening = open_first(
            &self.cfg.endpoints,
            first,
            &self.cfg.timing,
            &self.urgency,
            &mut self.repeated,
        )
        .await;
        let outcome = match opening.ws {
            Some(ws) => self.log_in(ws, opening.endpoint).await,
            None => Outcome::Failed,
        };
        Try {
            outcome,
            endpoint: opening.endpoint,
            started: opening.started,
            reached_server: opening.reached_server,
        }
    }

    async fn log_in(&mut self, mut ws: Ws, endpoint: usize) -> Outcome {
        let ep = self.cfg.endpoints[endpoint].clone();
        let patient = self.cfg.timing.handshake;
        let hurried = if self.ids.device_id().is_some() {
            self.cfg.timing.urgent_connect
        } else {
            // The server accepts few registrations an hour from one address.
            patient
        };
        let opened = tokio::time::Instant::now();
        self.login_unanswered = false;
        let urgency = self.urgency.clone();
        let done = urgency
            .within(patient, hurried, self.handshake(&mut ws))
            .await;
        if self.login_unanswered {
            self.late_login_until = Some(opened + self.cfg.timing.late_login);
        }
        let (device_id, heartbeat) = match done {
            Some(Ok(v)) => v,
            Some(Err(HandshakeError::Ended(outcome))) => return outcome,
            Some(Err(HandshakeError::Failed(why))) => {
                tracing::info!("signaling: {ep}: {why}");
                return Outcome::Failed;
            }
            None => {
                tracing::info!("signaling: {ep}: handshake timed out");
                return Outcome::Failed;
            }
        };
        tracing::info!("signaling: online at {ep} as {device_id}");
        if let Some(t) = self.urgency.waited() {
            tracing::info!(
                "signaling: back after {:.1} s, with a session waiting to be restored",
                t.as_secs_f64()
            );
        }
        self.status.send_replace(Status::Online { device_id });
        self.urgency.set_online(true);
        let outcome = self.online(&mut ws, heartbeat).await;
        self.urgency.set_online(false);
        outcome
    }

    /// `ServerHello` → `ClientHello` → `Register`/`Login` (§4.1, §4.2).
    /// Returns the device ID and the heartbeat interval.
    async fn handshake(&mut self, ws: &mut Ws) -> Result<(String, Duration), HandshakeError> {
        let hello = match recv(ws).await {
            Ok(Body::ServerHello(h)) => h,
            Ok(Body::Error(e)) => return Err(refusal(e.code())),
            Ok(other) => {
                return Err(HandshakeError::Failed(format!(
                    "expected ServerHello, got {}",
                    name(&other)
                )));
            }
            Err(e) => return Err(HandshakeError::Failed(e)),
        };
        let skew = unix_now_s() - i64::try_from(hello.server_time_s).unwrap_or(i64::MAX);
        if skew.abs() > CLOCK_SKEW_WARN_S {
            tracing::warn!("local clock differs from the signaling server by {skew} s");
            if !self.emit(SignalEvent::ClockSkew { seconds: skew }).await {
                return Err(HandshakeError::Ended(Outcome::Shutdown));
            }
        }
        send(
            ws,
            Body::ClientHello(ClientHello {
                version: Some(self.cfg.version.clone()),
                locale: self.cfg.locale.clone(),
            }),
        )
        .await
        .map_err(HandshakeError::Failed)?;

        let pk = self.key.public_key().to_bytes().to_vec();
        let known = self.ids.device_id();
        let invite = if known.is_none() {
            self.cfg.invite.invite_code()
        } else {
            None
        };
        self.sent_invite.clone_from(&invite);
        let request = match &known {
            Some(id) => Body::Login(Login {
                device_id: id.clone(),
                device_pk: pk,
                signature: sign_login(&self.key, &hello.nonce, id)
                    .map_err(|e| HandshakeError::Failed(e.to_string()))?
                    .to_bytes()
                    .to_vec(),
            }),
            None => Body::Register(Register {
                device_pk: pk,
                signature: sign_register(&self.key, &hello.nonce)
                    .map_err(|e| HandshakeError::Failed(e.to_string()))?
                    .to_bytes()
                    .to_vec(),
                invite_code: invite
                    .as_ref()
                    .map(|c| c.as_str().to_owned())
                    .unwrap_or_default(),
            }),
        };
        self.login_unanswered = true;
        send(ws, request).await.map_err(HandshakeError::Failed)?;
        let answer = recv(ws).await;
        self.login_unanswered = answer.is_err();

        match answer {
            Ok(Body::LoggedIn(l)) if known.as_deref() == Some(l.device_id.as_str()) => {
                let s = if l.heartbeat_interval_s == 0 {
                    DEFAULT_HEARTBEAT_S
                } else {
                    l.heartbeat_interval_s
                };
                Ok((l.device_id, Duration::from_secs(u64::from(s))))
            }
            Ok(Body::Registered(r)) if known.is_none() => {
                if DeviceId::parse(&r.device_id).is_err() {
                    return Err(HandshakeError::Failed(
                        "server assigned an invalid device ID".into(),
                    ));
                }
                if let Some(code) = &invite {
                    // Also when the server knew the key and used nothing:
                    // the code did its job either way.
                    self.cfg.invite.used(code);
                }
                self.sent_invite = None;
                let previous = self.previous_id.take();
                if let Err(e) = self.ids.set_device_id(Some(r.device_id.clone())) {
                    // Without the ID saved the next start registers again and
                    // gets the same ID back (same key), so carry on.
                    tracing::error!("cannot save the device ID: {e}");
                }
                if previous.as_deref() != Some(r.device_id.as_str()) {
                    if let Some(old) = &previous {
                        tracing::warn!("device ID changed from {old} to {}", r.device_id);
                    }
                    let ev = SignalEvent::DeviceIdAssigned {
                        previous,
                        device_id: r.device_id.clone(),
                    };
                    if !self.emit(ev).await {
                        return Err(HandshakeError::Ended(Outcome::Shutdown));
                    }
                }
                Ok((
                    r.device_id,
                    Duration::from_secs(u64::from(DEFAULT_HEARTBEAT_S)),
                ))
            }
            Ok(Body::Error(e)) => Err(refusal(e.code())),
            Ok(other) => Err(HandshakeError::Failed(format!(
                "unexpected {}",
                name(&other)
            ))),
            Err(e) => Err(HandshakeError::Failed(e)),
        }
    }

    async fn online(&mut self, ws: &mut Ws, interval: Duration) -> Outcome {
        let since = Instant::now();
        let ended = |why: String| Outcome::Ended {
            online_for: since.elapsed(),
            why,
        };
        let mut last_ack = Instant::now();
        let mut last_heard = Instant::now();
        // Set while a probe is unanswered.
        let mut probe_until: Option<tokio::time::Instant> = None;
        let timing = self.cfg.timing.clone();
        let mut beat = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
        loop {
            tokio::select! {
                frame = ws.next() => {
                    let body = frame_body(frame);
                    if body.is_ok() {
                        last_heard = Instant::now();
                        probe_until = None;
                    }
                    let body = match body {
                        Ok(Some(b)) => b,
                        Ok(None) => continue,
                        Err(e) => return ended(e),
                    };
                    let ev = match body {
                        Body::HeartbeatAck(_) => {
                            last_ack = Instant::now();
                            continue;
                        }
                        Body::Peer(env) => SignalEvent::Envelope(env),
                        Body::TurnCredentials(t) => SignalEvent::TurnCredentials(t),
                        Body::Presence(p) => SignalEvent::Presence(p),
                        Body::Error(e) if !e.session_id.is_empty() => SignalEvent::SessionError(e),
                        Body::Error(e) => match e.code() {
                            ErrorCode::ReplacedByNewLogin => {
                                return Outcome::Replaced {
                                    online_for: since.elapsed(),
                                };
                            }
                            ErrorCode::DeviceRevoked => return Outcome::Revoked,
                            code => {
                                tracing::warn!("signaling error {}", code.as_str_name());
                                continue;
                            }
                        },
                        other => {
                            tracing::debug!("ignoring {} from the server", name(&other));
                            continue;
                        }
                    };
                    if !self.emit(ev).await {
                        let _ = ws.close(None).await;
                        return Outcome::Shutdown;
                    }
                }
                _ = beat.tick() => {
                    if last_ack.elapsed() >= interval * 2 {
                        return ended("no heartbeat acknowledgement for two intervals".into());
                    }
                    if let Err(e) = send(ws, Body::Heartbeat(Heartbeat {})).await {
                        return ended(e);
                    }
                }
                () = self.probe.notified(), if probe_until.is_none() => {
                    if let Err(e) = send(ws, Body::Heartbeat(Heartbeat {})).await {
                        return ended(e);
                    }
                    probe_until = Some(tokio::time::Instant::now() + timing.probe_answer);
                }
                () = sleep_until(probe_until) => {
                    return ended("no answer to a connection check".into());
                }
                msg = self.out.recv() => match msg {
                    Some(body) => {
                        // Such as the controller's ICE restart: it must not
                        // vanish in a dead connection for a minute.
                        if matches!(body, Body::Peer(_))
                            && last_heard.elapsed() > timing.quiet_before_probe
                        {
                            self.probe.notify_one();
                        }
                        if let Err(e) = send(ws, body).await {
                            return ended(e);
                        }
                    }
                    None => {
                        let _ = ws.close(None).await;
                        return Outcome::Shutdown;
                    }
                },
            }
        }
    }
}

/// Never, without a time.
async fn sleep_until(at: Option<tokio::time::Instant>) {
    match at {
        Some(t) => tokio::time::sleep_until(t).await,
        None => std::future::pending().await,
    }
}

/// Maps a refusal during the handshake.
fn refusal(code: ErrorCode) -> HandshakeError {
    HandshakeError::Ended(match code {
        ErrorCode::DeviceUnknown | ErrorCode::DeviceKeyMismatch => Outcome::Reregister,
        ErrorCode::DeviceRevoked => Outcome::Revoked,
        ErrorCode::UpgradeRequired | ErrorCode::ProtocolUnsupported => Outcome::UpgradeRequired,
        ErrorCode::InviteRequired => Outcome::Invite(OfflineReason::InviteRequired),
        ErrorCode::InviteInvalid => Outcome::Invite(OfflineReason::InviteInvalid),
        other => return HandshakeError::Failed(format!("refused: {}", other.as_str_name())),
    })
}

fn unix_now_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn name(body: &Body) -> &'static str {
    match body {
        Body::ServerHello(_) => "ServerHello",
        Body::ClientHello(_) => "ClientHello",
        Body::Register(_) => "Register",
        Body::Registered(_) => "Registered",
        Body::Login(_) => "Login",
        Body::LoggedIn(_) => "LoggedIn",
        Body::Heartbeat(_) => "Heartbeat",
        Body::HeartbeatAck(_) => "HeartbeatAck",
        Body::WatchPresence(_) => "WatchPresence",
        Body::UnwatchPresence(_) => "UnwatchPresence",
        Body::Presence(_) => "Presence",
        Body::Peer(_) => "PeerEnvelope",
        Body::TurnCredentials(_) => "TurnCredentials",
        Body::TurnRefresh(_) => "TurnRefresh",
        Body::Error(_) => "Error",
    }
}

async fn send(ws: &mut Ws, body: Body) -> Result<(), String> {
    let mut message = SignalMessage { body: Some(body) };
    let msg = message.encode_to_vec();
    // The invite code in a `Register` is a secret (ADR 0004). The encoded
    // frame goes to the WebSocket library, which does not wipe it.
    if let Some(Body::Register(r)) = &mut message.body {
        zeroize::Zeroize::zeroize(&mut r.invite_code);
    }
    drop(message);
    if msg.len() > MAX_MESSAGE_BYTES {
        return Err(format!(
            "outgoing message of {} bytes is too large",
            msg.len()
        ));
    }
    ws.send(Message::Binary(msg.into()))
        .await
        .map_err(|e| e.to_string())
}

/// Decodes one frame: `Ok(None)` for control frames, an error for anything
/// that ends the connection (text frames, oversized or malformed messages).
fn frame_body(
    frame: Option<Result<Message, tokio_tungstenite::tungstenite::Error>>,
) -> Result<Option<Body>, String> {
    match frame {
        None => Err("connection closed".into()),
        Some(Err(e)) => Err(e.to_string()),
        Some(Ok(Message::Binary(b))) => {
            if b.len() > MAX_MESSAGE_BYTES {
                return Err("oversized message".into());
            }
            let msg = SignalMessage::decode(b).map_err(|e| format!("malformed message: {e}"))?;
            // An empty or unknown body is ignored (protocol §3.4).
            Ok(msg.body)
        }
        Some(Ok(Message::Text(_))) => Err("text frame (only binary frames are allowed)".into()),
        Some(Ok(Message::Close(_))) => Err("server closed the connection".into()),
        Some(Ok(_)) => Ok(None),
    }
}

async fn recv(ws: &mut Ws) -> Result<Body, String> {
    loop {
        if let Some(b) = frame_body(ws.next().await)? {
            return Ok(b);
        }
    }
}
