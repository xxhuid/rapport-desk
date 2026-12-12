//! One device connection: handshake, registration or login, then the online
//! loop (`docs/protocol.md` §3.1, §4).
//!
//! Logs carry only metadata (device ID, IP, message kind, session ID, result
//! code); never PAKE messages or ciphertext (`docs/security.md` §6.1).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::ws::{CloseFrame, Message, WebSocket, close_code};
use futures_util::StreamExt;
use prost::Message as _;
use rapport_crypto::identity::{self, PublicKey, Signature};
use rapport_protocol::v1::{
    ClientHello, Error as ErrorMsg, ErrorCode, HeartbeatAck, LoggedIn, Login, Register, Registered,
    ServerHello, SignalMessage, peer_envelope, signal_message::Body,
};
use rapport_protocol::{PROTOCOL_MAJOR, PROTOCOL_MINOR};
use tokio::time::{sleep_until, timeout, timeout_at};

use crate::config::Version;
use crate::hub::{Hub, Inbox, Outbound, Outbox, Reject, canonical_device_id};
use crate::ids;
use crate::invite;
use crate::limits::TokenBucket;
use crate::net::limit_key;
use crate::store::{Admitted, Registration, Store, StoreError, run_blocking};

const NONCE_LEN: usize = 32;
/// A frame the client has not taken within this time ends the connection,
/// so a client that stops reading cannot pin memory (`docs/security.md` §6.1).
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a completed session lets the pair watch each other's presence
/// and skip the per-target limits (§4.4).
const KNOWN_PAIR_WINDOW_S: u64 = 24 * 3600;

pub fn unix_now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Why a connection ended, for the log.
#[derive(Debug)]
enum End {
    /// The peer closed or the socket failed.
    Gone,
    /// We sent this error and closed.
    Error(ErrorCode, &'static str),
    /// Closed without an error message (text frame, too slow, idle).
    Silent(&'static str),
}

/// The `Error` sent to the client. The English `debug` text goes out only
/// for mistakes in the client's own input; for everything else it could tell
/// cases apart that the code deliberately merges (e.g. unknown ID vs. key
/// mismatch at login), so it stays in the server log.
fn error_message(r: &Reject) -> SignalMessage {
    let debug = match r.code {
        ErrorCode::MalformedMessage | ErrorCode::UnexpectedMessage => r.debug,
        _ => "",
    };
    SignalMessage {
        body: Some(Body::Error(ErrorMsg {
            code: r.code.into(),
            args: Default::default(),
            debug: debug.into(),
            retry_after_s: r.retry_after_s,
            session_id: r.session_id.clone(),
        })),
    }
}

/// Message kind for logs.
fn kind(body: &Body) -> &'static str {
    match body {
        Body::ServerHello(_) => "server_hello",
        Body::ClientHello(_) => "client_hello",
        Body::Register(_) => "register",
        Body::Registered(_) => "registered",
        Body::Login(_) => "login",
        Body::LoggedIn(_) => "logged_in",
        Body::Heartbeat(_) => "heartbeat",
        Body::HeartbeatAck(_) => "heartbeat_ack",
        Body::WatchPresence(_) => "watch_presence",
        Body::UnwatchPresence(_) => "unwatch_presence",
        Body::Presence(_) => "presence",
        Body::Peer(_) => "peer",
        Body::TurnCredentials(_) => "turn_credentials",
        Body::TurnRefresh(_) => "turn_refresh",
        Body::Error(_) => "error",
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Conn {
    hub: Arc<Hub>,
    socket: WebSocket,
    ip: IpAddr,
    conn_id: u64,
    out: Outbox,
    inbox: Inbox,
    rate: TokenBucket,
    last_seen: Instant,
    /// Watched targets and when each permission lapses.
    watching: Vec<(String, Instant)>,
    /// Set once a send failed; no further sends are attempted.
    broken: Option<&'static str>,
}

/// Serves one upgraded WebSocket until it closes.
pub async fn serve(hub: Arc<Hub>, socket: WebSocket, ip: IpAddr) {
    let (out, inbox) = Outbox::new();
    let limits = &hub.config.limits;
    let now = Instant::now();
    let rate = TokenBucket::new(
        limits.message_burst,
        limits.messages_per_s,
        Duration::from_secs(1),
        now,
    );
    let conn_id = hub.next_conn_id();
    let mut conn = Conn {
        hub,
        socket,
        ip,
        conn_id,
        out,
        inbox,
        rate,
        last_seen: now,
        watching: Vec::new(),
        broken: None,
    };
    let mut device = None;
    let end = conn.run(&mut device).await;
    if let Some(id) = &device {
        conn.hub.go_offline(id, conn_id, Instant::now());
        for (target, _) in std::mem::take(&mut conn.watching) {
            conn.hub.unwatch(conn_id, &target);
        }
    }
    match &end {
        End::Error(code, why) => tracing::info!(
            ip = %ip, device = device.as_deref().unwrap_or("-"),
            code = ?code, reason = why, "connection closed"
        ),
        End::Silent(why) => tracing::info!(
            ip = %ip, device = device.as_deref().unwrap_or("-"), reason = why, "connection closed"
        ),
        End::Gone => tracing::debug!(
            ip = %ip, device = device.as_deref().unwrap_or("-"), "connection ended"
        ),
    }
}

impl Conn {
    async fn run(&mut self, device: &mut Option<String>) -> End {
        let mut nonce = [0u8; NONCE_LEN];
        if getrandom::fill(&mut nonce).is_err() {
            return self
                .close_with(&Reject::fatal(ErrorCode::Internal, "rng"))
                .await;
        }
        let cfg = Arc::clone(&self.hub.config);
        let hello = SignalMessage {
            body: Some(Body::ServerHello(ServerHello {
                server_time_s: unix_now_s(),
                nonce: nonce.to_vec(),
                min_protocol_major: PROTOCOL_MAJOR,
                max_protocol_major: PROTOCOL_MAJOR,
                protocol_minor: PROTOCOL_MINOR,
                min_client_version: format!(
                    "{}.{}.{}",
                    cfg.min_client_version.0, cfg.min_client_version.1, cfg.min_client_version.2
                ),
                server_id: cfg.server_id.clone(),
            })),
        };
        if self.send(&hello).await.is_err() {
            return self.failed();
        }

        // Handshake: ClientHello, then Register or Login, within the limit.
        let deadline = tokio::time::Instant::now() + cfg.limits.handshake_timeout();
        let id = match timeout_at(deadline, self.handshake(&nonce)).await {
            Ok(Ok(id)) => id,
            Ok(Err(end)) => return end,
            Err(_) => {
                return self
                    .close_with(&Reject::fatal(
                        ErrorCode::RegistrationTimeout,
                        "handshake timeout",
                    ))
                    .await;
            }
        };
        self.hub
            .go_online(&id, self.conn_id, self.out.clone(), Instant::now());
        *device = Some(id.clone());
        self.online(&id).await
    }

    /// Reads the next signal message, enforcing frame type, size (via the
    /// upgrade config), rate and decoding. `Ok(None)` means: ignore.
    async fn read(&mut self) -> Result<Option<SignalMessage>, End> {
        loop {
            let kill = Arc::clone(&self.inbox.kill);
            let frame = tokio::select! {
                f = self.socket.next() => f,
                () = kill.notified() => return Err(End::Silent("outbox full")),
                item = self.inbox.recv() => {
                    match item {
                        Some(Outbound::Message(m)) => {
                            if self.send(&m).await.is_err() {
                                return Err(self.failed());
                            }
                            continue;
                        }
                        Some(Outbound::Close(code)) => {
                            return Err(self.close_with(&Reject::fatal(code, "closed by server")).await);
                        }
                        None => return Err(End::Gone),
                    }
                }
            };
            let frame = match frame {
                Some(Ok(frame)) => frame,
                // Oversize frames (over 64 KiB) and WebSocket protocol
                // violations end up here, as do resets.
                Some(Err(e)) => {
                    tracing::info!(ip = %self.ip, error = %e, "read failed");
                    return Err(End::Silent("read error"));
                }
                None => return Err(End::Gone),
            };
            let data = match frame {
                Message::Binary(data) => data,
                Message::Text(_) => {
                    return Err(self.close_silently("text frame").await);
                }
                // Ping/Pong do not count as activity: liveness is the
                // `Heartbeat` message (§4.3).
                Message::Ping(_) | Message::Pong(_) => continue,
                Message::Close(_) => return Err(End::Gone),
            };
            let now = Instant::now();
            self.last_seen = now;
            if self.rate.try_take(now).is_err() {
                return Err(self
                    .close_with(&Reject::fatal(ErrorCode::RateLimited, "message rate"))
                    .await);
            }
            return match SignalMessage::decode(data) {
                Ok(m) if m.body.is_some() => Ok(Some(m)),
                // Unknown oneof branch: ignore (§3.4).
                Ok(_) => Ok(None),
                Err(_) => Err(self
                    .close_with(&Reject::fatal(ErrorCode::MalformedMessage, "decode"))
                    .await),
            };
        }
    }

    async fn handshake(&mut self, nonce: &[u8; NONCE_LEN]) -> Result<String, End> {
        let hello = loop {
            match self.read().await?.and_then(|m| m.body) {
                Some(Body::ClientHello(h)) => break h,
                None => {}
                Some(_) => {
                    return Err(self
                        .close_with(&Reject::fatal(
                            ErrorCode::UnexpectedMessage,
                            "expected hello",
                        ))
                        .await);
                }
            }
        };
        if let Err(r) = self.check_hello(&hello) {
            return Err(self.close_with(&r).await);
        }
        loop {
            let result = match self.read().await?.and_then(|m| m.body) {
                Some(Body::Register(r)) => self.register(r, nonce).await,
                Some(Body::Login(l)) => self.login(l, nonce).await,
                None => continue,
                Some(_) => Err(Reject::fatal(
                    ErrorCode::UnexpectedMessage,
                    "expected register or login",
                )),
            };
            return match result {
                Ok(id) => Ok(id),
                Err(r) => Err(self.close_with(&r).await),
            };
        }
    }

    fn check_hello(&self, hello: &ClientHello) -> Result<(), Reject> {
        let Some(v) = hello.version.as_ref() else {
            return Err(Reject::fatal(ErrorCode::MalformedMessage, "no version"));
        };
        if v.protocol_major != PROTOCOL_MAJOR {
            return Err(Reject::fatal(
                ErrorCode::ProtocolUnsupported,
                "protocol major",
            ));
        }
        let client = Version::parse(&v.client_version)
            .ok_or_else(|| Reject::fatal(ErrorCode::MalformedMessage, "client_version"))?;
        if client < self.hub.config.min_client_version {
            return Err(Reject::fatal(ErrorCode::UpgradeRequired, "client too old"));
        }
        Ok(())
    }

    async fn register(&mut self, mut msg: Register, nonce: &[u8]) -> Result<String, Reject> {
        // A secret (ADR 0004): only its hash goes further, and the string
        // is wiped when this function returns.
        let code = zeroize::Zeroizing::new(std::mem::take(&mut msg.invite_code));
        let admission = invite::admission(self.hub.config.registration, &code);
        drop(code);
        // Every attempt counts, invite errors included (§4.2).
        self.hub
            .register_limit
            .check(&limit_key(self.ip), Instant::now())
            .map_err(|s| {
                let mut r = Reject::fatal(ErrorCode::RateLimited, "registration rate");
                r.retry_after_s = s;
                r
            })?;
        let pk = PublicKey::from_bytes(&msg.device_pk)
            .map_err(|_| Reject::fatal(ErrorCode::MalformedMessage, "device_pk"))?;
        let sig = Signature::from_bytes(&msg.signature)
            .map_err(|_| Reject::fatal(ErrorCode::MalformedMessage, "signature length"))?;
        identity::verify_register(&pk, nonce, &sig)
            .map_err(|_| Reject::fatal(ErrorCode::InvalidSignature, "register signature"))?;

        let pk_bytes = pk.to_bytes();
        let now_s = unix_now_s();
        let result = run_blocking(&self.hub.store, move |s| {
            let reg = s.register(&pk_bytes, &admission, now_s, &mut || {
                ids::new_device_id().ok().map(|id| id.as_str().to_owned())
            })?;
            let revoked = s.device(reg.device_id())?.is_some_and(|d| d.revoked);
            Ok((reg, revoked))
        })
        .await;
        let (reg, revoked) = result.map_err(|e| match e {
            StoreError::InviteRequired => {
                tracing::info!(ip = %self.ip, "registration without an invite code");
                Reject::fatal(ErrorCode::InviteRequired, "invite required")
            }
            StoreError::InviteInvalid => {
                tracing::info!(ip = %self.ip, "registration with an unusable invite code");
                Reject::fatal(ErrorCode::InviteInvalid, "invite invalid")
            }
            StoreError::IdExhausted => {
                tracing::error!("device ID allocation exhausted its retries");
                Reject::fatal(ErrorCode::IdExhausted, "id exhausted")
            }
            e => {
                tracing::error!(error = %e, "register failed");
                Reject::fatal(ErrorCode::Internal, "storage")
            }
        })?;
        if revoked {
            return Err(Reject::fatal(ErrorCode::DeviceRevoked, "revoked"));
        }
        let id = match reg {
            Registration::Existing(id) => {
                tracing::info!(ip = %self.ip, device = %id, "registered again (known key)");
                id
            }
            Registration::New { device_id, how } => {
                match how {
                    Admitted::Open => {
                        tracing::info!(ip = %self.ip, device = %device_id, "registered");
                    }
                    Admitted::AllowedKey => tracing::info!(
                        ip = %self.ip, device = %device_id, "registered (allowed key)"
                    ),
                    Admitted::Invite { hash_prefix } => tracing::info!(
                        ip = %self.ip, device = %device_id, invite = %hash_prefix,
                        "registered with invite"
                    ),
                }
                device_id
            }
        };
        self.send(&SignalMessage {
            body: Some(Body::Registered(Registered {
                device_id: id.clone(),
            })),
        })
        .await
        .map_err(|()| Reject::fatal(ErrorCode::Internal, "send"))?;
        Ok(id)
    }

    async fn login(&mut self, msg: Login, nonce: &[u8]) -> Result<String, Reject> {
        let id = canonical_device_id(&msg.device_id)
            .ok_or_else(|| Reject::fatal(ErrorCode::MalformedMessage, "device_id"))?;
        let pk = PublicKey::from_bytes(&msg.device_pk)
            .map_err(|_| Reject::fatal(ErrorCode::MalformedMessage, "device_pk"))?;
        let sig = Signature::from_bytes(&msg.signature)
            .map_err(|_| Reject::fatal(ErrorCode::MalformedMessage, "signature length"))?;
        // The signature covers this connection's fresh nonce, so an old
        // Login cannot be replayed.
        identity::verify_login(&pk, nonce, &id, &sig)
            .map_err(|_| Reject::fatal(ErrorCode::InvalidSignature, "login signature"))?;

        let lookup = id.clone();
        let record = run_blocking(&self.hub.store, move |s| s.device(&lookup))
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "login lookup failed");
                Reject::fatal(ErrorCode::Internal, "storage")
            })?;
        // An unknown ID and a key mismatch get the same answer, so Login
        // cannot be used to probe which IDs exist (like PEER_NOT_FOUND, §10).
        let record = match record {
            Some(r) if r.public_key == pk.to_bytes() => r,
            Some(_) => {
                tracing::info!(ip = %self.ip, device = %id, "login with a different key");
                return Err(Reject::fatal(ErrorCode::DeviceUnknown, "key mismatch"));
            }
            None => return Err(Reject::fatal(ErrorCode::DeviceUnknown, "unknown id")),
        };
        if record.revoked {
            return Err(Reject::fatal(ErrorCode::DeviceRevoked, "revoked"));
        }
        let limits = &self.hub.config.limits;
        self.send(&SignalMessage {
            body: Some(Body::LoggedIn(LoggedIn {
                device_id: id.clone(),
                heartbeat_interval_s: limits.heartbeat_interval_s,
                session_ttl_s: limits.session_ttl_s,
            })),
        })
        .await
        .map_err(|()| Reject::fatal(ErrorCode::Internal, "send"))?;
        tracing::info!(ip = %self.ip, device = %id, "logged in");
        Ok(id)
    }

    async fn online(&mut self, me: &str) -> End {
        let ttl = self.hub.config.limits.session_ttl();
        loop {
            let idle_deadline = tokio::time::Instant::from_std(self.last_seen + ttl);
            let msg = tokio::select! {
                r = self.read() => r,
                () = sleep_until(idle_deadline) => {
                    return self.close_silently("idle").await;
                }
            };
            let body = match msg {
                Ok(Some(m)) => m.body,
                Ok(None) => continue,
                Err(end) => return end,
            };
            let Some(body) = body else { continue };
            let k = kind(&body);
            let result = self.handle(me, body).await;
            if let Err(r) = result {
                tracing::info!(
                    ip = %self.ip, device = me, kind = k, session = %hex(&r.session_id),
                    code = ?r.code, reason = r.debug, "rejected"
                );
                if r.fatal {
                    return self.close_with(&r).await;
                }
                if self.send(&error_message(&r)).await.is_err() {
                    return self.failed();
                }
            }
        }
    }

    async fn handle(&mut self, me: &str, body: Body) -> Result<(), Reject> {
        match body {
            Body::Heartbeat(_) => self
                .send(&SignalMessage {
                    body: Some(Body::HeartbeatAck(HeartbeatAck {
                        server_time_s: unix_now_s(),
                    })),
                })
                .await
                .map_err(|()| Reject::fatal(ErrorCode::Internal, "send")),
            Body::WatchPresence(w) => self.watch(me, &w.device_id).await,
            Body::UnwatchPresence(w) => {
                if let Some(pos) = self.watching.iter().position(|(t, _)| *t == w.device_id) {
                    let (target, _) = self.watching.swap_remove(pos);
                    self.hub.unwatch(self.conn_id, &target);
                }
                Ok(())
            }
            Body::Peer(env) => {
                let session = hex(&env.session_id);
                if matches!(env.body, Some(peer_envelope::Body::ConnectRequest(_))) {
                    self.hub
                        .check_connect_source(self.ip, Instant::now())
                        .map_err(|s| {
                            let mut r =
                                Reject::new(ErrorCode::RateLimited, "connect request rate (ip)");
                            r.retry_after_s = s;
                            r.session_id = env.session_id.clone();
                            r
                        })?;
                }
                let known = match (&env.body, canonical_device_id(&env.to_device_id)) {
                    (Some(peer_envelope::Body::ConnectRequest(_)), Some(to)) => {
                        // Too many failed logins from `me` to `to`: refused
                        // before the database is asked (task 2.8).
                        self.hub
                            .check_auth_pair(me, &to, Instant::now())
                            .map_err(|s| {
                                let mut r =
                                    Reject::new(ErrorCode::RateLimited, "failed logins (pair)");
                                r.retry_after_s = s;
                                r.session_id = env.session_id.clone();
                                r
                            })?;
                        known_until(Arc::clone(&self.hub.store), me.to_owned(), to)
                            .await
                            .is_some()
                    }
                    _ => false,
                };
                let routed = self.hub.route(me, self.ip, env, known, Instant::now())?;
                if let Some((controller, agent, sid)) = routed.accepted {
                    self.hub.issue_turn(&controller, &agent, &sid, unix_now_s());
                    tracing::info!(device = me, session = %session, "session accepted");
                }
                if let Some((c, a)) = routed.established {
                    let now_s = unix_now_s();
                    if let Err(e) =
                        run_blocking(&self.hub.store, move |s| s.record_accept(&c, &a, now_s)).await
                    {
                        tracing::error!(error = %e, "record_accept failed");
                    }
                    tracing::info!(device = me, session = %session, "session established");
                }
                Ok(())
            }
            Body::TurnRefresh(t) => {
                let (controller, agent, sid) =
                    self.hub.turn_refresh(me, &t.session_id, Instant::now())?;
                self.hub.issue_turn(&controller, &agent, &sid, unix_now_s());
                Ok(())
            }
            // Clients do not send these; Error from a client is ignored.
            Body::Error(_) => Ok(()),
            _ => Err(Reject::new(
                ErrorCode::UnexpectedMessage,
                "not a client message",
            )),
        }
    }

    /// `WatchPresence` (§4.4): only for a device `me` completed a session
    /// with in the last 24 hours, and only until that window closes.
    async fn watch(&mut self, me: &str, target: &str) -> Result<(), Reject> {
        let not_allowed = || Reject::new(ErrorCode::NotAllowed, "watch not allowed");
        let target = canonical_device_id(target).ok_or_else(not_allowed)?;
        let now = Instant::now();
        self.watching.retain(|(_, until)| *until > now);
        if self.watching.iter().any(|(t, _)| *t == target) {
            return self
                .send_presence(&target, self.hub.is_online(&target))
                .await;
        }
        if self.watching.len() >= self.hub.config.limits.max_watches {
            return Err(Reject::new(ErrorCode::RateLimited, "too many watches"));
        }
        let until = known_until(Arc::clone(&self.hub.store), me.to_owned(), target.clone())
            .await
            .ok_or_else(not_allowed)?;
        let online = self.hub.watch(self.conn_id, &self.out, &target, until);
        self.watching.push((target.clone(), until));
        self.send_presence(&target, online).await
    }

    async fn send_presence(&mut self, target: &str, online: bool) -> Result<(), Reject> {
        self.send(&SignalMessage {
            body: Some(Body::Presence(rapport_protocol::v1::Presence {
                device_id: target.to_owned(),
                online,
            })),
        })
        .await
        .map_err(|()| Reject::fatal(ErrorCode::Internal, "send"))
    }

    /// Sends one frame. Fails if the socket errors, the client does not
    /// take the frame within [`SEND_TIMEOUT`], or the connection's outbox
    /// overflowed meanwhile; after a failure nothing more is sent.
    async fn send_frame(&mut self, frame: Message) -> Result<(), ()> {
        if self.broken.is_some() {
            return Err(());
        }
        let kill = Arc::clone(&self.inbox.kill);
        let result = tokio::select! {
            r = timeout(SEND_TIMEOUT, self.socket.send(frame)) => match r {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) => Err("send failed"),
                Err(_) => Err("send timeout"),
            },
            () = kill.notified() => Err("outbox full"),
        };
        result.map_err(|why| self.broken = Some(why))
    }

    async fn send(&mut self, msg: &SignalMessage) -> Result<(), ()> {
        self.send_frame(Message::Binary(msg.encode_to_vec().into()))
            .await
    }

    /// How the connection ended after a failed send.
    fn failed(&self) -> End {
        match self.broken {
            Some("send failed") | None => End::Gone,
            Some(why) => End::Silent(why),
        }
    }

    async fn close_frame(&mut self) {
        let _ = self
            .send_frame(Message::Close(Some(CloseFrame {
                code: close_code::POLICY,
                reason: "".into(),
            })))
            .await;
    }

    async fn close_with(&mut self, r: &Reject) -> End {
        if self.broken.is_some() {
            return self.failed();
        }
        let _ = self.send(&error_message(r)).await;
        self.close_frame().await;
        End::Error(r.code, r.debug)
    }

    async fn close_silently(&mut self, why: &'static str) -> End {
        self.close_frame().await;
        End::Silent(why)
    }
}

/// If `a` and `b` completed a session in the last 24 hours, when that
/// window closes. Storage errors count as "no".
async fn known_until(store: Arc<dyn Store>, a: String, b: String) -> Option<Instant> {
    let last = match run_blocking(&store, move |s| s.last_accept(&a, &b)).await {
        Ok(last) => last?,
        Err(e) => {
            tracing::error!(error = %e, "last_accept failed");
            return None;
        }
    };
    let left = last
        .saturating_add(KNOWN_PAIR_WINDOW_S)
        .saturating_sub(unix_now_s());
    (left > 0).then(|| Instant::now() + Duration::from_secs(left))
}
