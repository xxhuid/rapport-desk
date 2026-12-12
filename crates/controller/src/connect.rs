//! One connection attempt, controller side (`docs/stage2-client-design.md`
//! §6): from `OpenLocalSession` to a WebRTC connection whose DTLS
//! certificate matched the sealed `Answer`.
//!
//! ```text
//! OpenLocalSession ─▶ ConnectRequest ─▶ ConnectAccept: key = pinned? (§6.3)
//!   ─▶ KE1 ─▶ (TURN credentials: Peer + Offer, in parallel) ─▶ KE2
//!   ─▶ on_ke2 (Argon2id, off the runtime) ─▶ KE3 + sealed Proof, [code], Offer
//!   ─▶ sealed Answer: fingerprint = its SDP's ─▶ candidates both ways
//!   ─▶ DTLS up: certificate = sealed fingerprint ─▶ address book ─▶ done
//! ```
//!
//! Security rules (AGENTS.md §6, `docs/security.md` §10.1):
//! * the password and code stay in [`Password`]/[`SecondFactorCode`]; the
//!   copies made for `on_ke2` are wiped, nothing is logged;
//! * a changed agent key stops the attempt **before** KE1;
//! * the agent key enters the address book only after OPAQUE proved it;
//! * the DTLS fingerprint is checked three times (own offer, sealed answer
//!   against its SDP, certificate against the sealed answer), in constant
//!   time; nothing from the data channels is used before the last check.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rapport_crypto::{IdentityKey, PublicKey};
use rapport_protocol::PROTOCOL_MAJOR;
use rapport_protocol::device_id::DeviceId;
use rapport_protocol::v1::{
    ErrorCode, IceCandidate as SealedCandidate, IceEndOfCandidates, Sealed, SessionDescription,
    TurnCredentials, VersionInfo, peer_envelope, sealed_payload,
};
use rapport_session::establish::{
    ControllerEstablish, ControllerFailure, FailureKind, SealedChannel,
};
use rapport_transport::{Event, IceCandidate, Peer, Role, TransportConfig};
use subtle::ConstantTimeEq;
use tokio::sync::mpsc;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::address_book::BookStore;
use crate::error::{ConnectError, Source};
use crate::link::{AgentLink, Inbound, LocalSession};
use crate::recovery::{Restarter, ice_servers};
use crate::secret::{Password, SecondFactorCode};

/// Transport events kept before the fingerprint checked out (as the agent,
/// review L4); more ends the attempt.
const EARLY_MAX_MESSAGES: usize = 16;
const EARLY_MAX_BYTES: usize = 64 * 1024;
/// Candidates kept while they cannot be used yet (before the keys, before
/// the answer). A real host has a handful.
const MAX_PENDING_CANDIDATES: usize = 64;
/// Local candidates are sent together, at most this often (4/s): the
/// agent relays every local controller's messages under one shared limit
/// (8/s, burst 20), and a refused message cannot be sent again (its
/// sealed sequence number is spent).
const FLUSH_EVERY: Duration = Duration::from_millis(250);

/// What the user asked for.
pub struct ConnectParams<'a> {
    pub target: DeviceId,
    pub password: &'a Password,
    pub second_factor: Option<&'a SecondFactorCode>,
    /// The new agent key the user accepted after
    /// [`ConnectError::IdentityChanged`]; replaces the pinned one for this
    /// attempt (design §6.3).
    pub accept_key: Option<[u8; 32]>,
}

#[derive(Debug, Clone)]
pub struct ConnectOptions {
    pub version: VersionInfo,
    /// Local UDP sockets for host candidates.
    pub udp_addrs: Vec<String>,
    /// Use the TURN servers from the signaling server.
    pub use_relay: bool,
    /// For `ConnectAccept` (or a refusal).
    pub accept_timeout: Duration,
    /// From `ConnectAccept` to the sealed `Answer` (protocol §4.5).
    pub auth_timeout: Duration,
    /// From the `Answer` to a verified DTLS connection (as the agent).
    pub connect_timeout: Duration,
}

impl ConnectOptions {
    pub fn new(version: VersionInfo) -> Self {
        Self {
            version,
            udp_addrs: TransportConfig::new(Role::Controller).udp_addrs,
            use_relay: true,
            accept_timeout: Duration::from_secs(15),
            auth_timeout: rapport_session::establish::AUTH_TIMEOUT,
            connect_timeout: Duration::from_secs(30),
        }
    }
}

/// Progress, for the UI (design §7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Contacting,
    Authenticating,
    Connecting,
}

/// A connected, verified session. The session layer (`ControllerSession`)
/// takes it from here; `early` holds what arrived before the fingerprint
/// check, in order, to be handled first.
pub struct Connection {
    pub session: LocalSession,
    pub peer: Arc<Peer>,
    pub events: mpsc::Receiver<Event>,
    pub early: Vec<Event>,
    /// Proven by OPAQUE and recorded in the address book.
    pub agent_pk: PublicKey,
    /// The sealed channel and both fingerprints, for ICE restarts.
    pub recovery: Restarter,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("session", &self.session)
            .field("agent_pk", &self.agent_pk)
            .finish_non_exhaustive()
    }
}

/// How an attempt failed, and what to tell the other side.
struct Fail {
    error: ConnectError,
    /// `Some`: send this `Hangup`; `None`: the other side ended it already
    /// or never heard of it.
    hangup: Option<ErrorCode>,
}

impl Fail {
    fn hang(code: ErrorCode, error: ConnectError) -> Self {
        Self {
            error,
            hangup: Some(code),
        }
    }

    fn quiet(error: ConnectError) -> Self {
        Self {
            error,
            hangup: None,
        }
    }

    /// A local fault. Only a fixed reason: library error texts may carry
    /// addresses or SDP lines.
    fn internal(what: &'static str) -> Self {
        Self::hang(ErrorCode::Internal, ConnectError::Internal(what.into()))
    }

    fn ipc(e: rapport_ipc::IpcError) -> Self {
        Self::quiet(ConnectError::ipc(e))
    }

    fn unexpected() -> Self {
        Self::hang(
            ErrorCode::UnexpectedMessage,
            ConnectError::Remote(ErrorCode::UnexpectedMessage),
        )
    }
}

/// The WebRTC side, ready before KE2 (design §6.5).
struct Prepared {
    peer: Arc<Peer>,
    events: mpsc::Receiver<Event>,
    offer: SessionDescription,
}

/// One attempt to connect to `params.target`. Dropping the future cancels
/// it (the session is hung up and closed in the background).
pub async fn connect(
    link: &AgentLink,
    key: &Arc<IdentityKey>,
    book: &BookStore,
    params: ConnectParams<'_>,
    opts: &ConnectOptions,
    progress: &mut (dyn FnMut(Stage) + Send),
) -> Result<Connection, ConnectError> {
    // A damaged book cannot say whether the key changed: stop, even with
    // a key the user accepted.
    let book_pin = book
        .load()
        .map_err(|e| ConnectError::Internal(e.to_string()))?
        .pinned(params.target.as_str());
    let accepted = params
        .accept_key
        .map(|k| PublicKey::from_bytes(&k))
        .transpose()
        .map_err(|_| ConnectError::Internal("accepted key is not a valid public key".into()))?;
    progress(Stage::Contacting);
    let mut session = link.open(&params.target).await.map_err(ConnectError::ipc)?;
    let mut prepared = None;
    let result = attempt(
        &mut session,
        &mut prepared,
        key,
        Pins {
            book: book_pin,
            accepted,
        },
        &params,
        opts,
        progress,
    )
    .await;
    match result {
        Ok(done) => {
            let Some(p) = prepared else {
                // `attempt` only succeeds with a prepared peer.
                session.hang_up(ErrorCode::Internal).await;
                return Err(ConnectError::Internal("no transport".into()));
            };
            if let Err(e) = book.update(|b| {
                b.record_login(
                    params.target.as_str(),
                    &done.agent_pk,
                    params.second_factor.is_some(),
                    now_s(),
                );
            }) {
                // The connection stands; the next one asks again.
                tracing::warn!("address book not updated: {e}");
            }
            Ok(Connection {
                session,
                peer: p.peer,
                events: p.events,
                early: done.early,
                agent_pk: done.agent_pk,
                recovery: done.recovery,
            })
        }
        Err(f) => {
            if let Some(p) = prepared {
                let _ = p.peer.close().await;
            }
            if matches!(f.error, ConnectError::SecurityCheckFailed(_)) {
                tracing::warn!(
                    "security: session {:?} to {}: {}",
                    session.id(),
                    params.target.as_str(),
                    f.error
                );
            } else {
                tracing::info!(
                    "session {:?} to {}: {}",
                    session.id(),
                    params.target.as_str(),
                    f.error
                );
            }
            match f.hangup {
                Some(code) => session.hang_up(code).await,
                None => session.close().await,
            }
            Err(f.error)
        }
    }
}

/// The agent keys this attempt may meet.
struct Pins {
    /// Trusted from an earlier login.
    book: Option<PublicKey>,
    /// A changed key the user has just accepted (design §6.3).
    accepted: Option<PublicKey>,
}

impl Pins {
    fn expected(&self) -> Option<PublicKey> {
        self.accepted.or(self.book)
    }
}

struct Done {
    agent_pk: PublicKey,
    early: Vec<Event>,
    recovery: Restarter,
}

async fn attempt(
    s: &mut LocalSession,
    prepared: &mut Option<Prepared>,
    key: &Arc<IdentityKey>,
    pins: Pins,
    params: &ConnectParams<'_>,
    opts: &ConnectOptions,
    progress: &mut (dyn FnMut(Stage) + Send),
) -> Result<Done, Fail> {
    let gave_code = params.second_factor.is_some();
    let (mut est, request) = ControllerEstablish::with_session_id(
        *s.id(),
        &key.public_key(),
        params.target.as_str(),
        opts.version.clone(),
    );
    s.send(peer_envelope::Body::ConnectRequest(request), Vec::new())
        .await
        .map_err(Fail::ipc)?;

    // -- ConnectAccept ------------------------------------------------------
    let mut turn = None;
    let deadline = Instant::now() + opts.accept_timeout;
    let raw = loop {
        let msg = tokio::time::timeout_at(deadline, s.recv())
            .await
            .map_err(|_| Fail::hang(ErrorCode::ConnectTimeout, ConnectError::NoAnswer))?;
        match msg {
            None => return Err(Fail::quiet(ConnectError::AgentDisconnected)),
            Some(Inbound::Turn(t)) => turn = Some(t),
            Some(Inbound::Error(e)) => {
                return Err(refused(
                    Source::Server,
                    e.code(),
                    Some(e.retry_after_s),
                    false,
                    gave_code,
                ));
            }
            Some(Inbound::Envelope(env)) => match env.body {
                Some(peer_envelope::Body::ConnectAccept(raw)) => break raw,
                Some(peer_envelope::Body::ConnectReject(r)) => {
                    return Err(refused(
                        Source::Agent,
                        r.code(),
                        Some(r.retry_after_s),
                        false,
                        gave_code,
                    ));
                }
                Some(peer_envelope::Body::Hangup(h)) => {
                    return Err(refused(Source::Agent, h.reason(), None, false, gave_code));
                }
                _ => return Err(Fail::unexpected()),
            },
        }
    };
    match est.on_accept(&raw, pins.expected().as_ref(), PROTOCOL_MAJOR) {
        Ok(_) => {}
        Err(ControllerFailure::IdentityChanged { offered }) => {
            // The dialog compares against the key the book trusts, not a
            // key accepted moments ago.
            let old = pins
                .book
                .or(pins.accepted)
                .map(|p| p.to_bytes())
                .unwrap_or_default();
            tracing::warn!(
                "security: session {:?}: the key of {} changed; stopped before the password was used",
                s.id(),
                params.target.as_str()
            );
            return Err(Fail::hang(
                ErrorCode::IdentityChanged,
                ConnectError::IdentityChanged { old, new: offered },
            ));
        }
        Err(ControllerFailure::Other(f)) => {
            return Err(Fail::hang(
                f.code,
                ConnectError::remote(Source::Agent, f.code, None, false, gave_code),
            ));
        }
    }

    // -- OPAQUE -------------------------------------------------------------
    progress(Stage::Authenticating);
    let ke1 = est
        .start_password(params.password.as_bytes())
        .map_err(|_| Fail::internal("KE1 could not be built"))?;
    s.send(peer_envelope::Body::OpaqueKe1(ke1), Vec::new())
        .await
        .map_err(Fail::ipc)?;
    let auth_deadline = Instant::now() + opts.auth_timeout;
    if let Some(t) = turn.take() {
        *prepared = Some(prepare(opts, Some(t)).await?);
    }
    let mut local_candidates: Vec<IceCandidate> = Vec::new();
    let mut gathered = false;
    let ke2 = loop {
        tokio::select! {
            msg = s.recv() => match msg {
                None => return Err(Fail::quiet(ConnectError::AgentDisconnected)),
                Some(Inbound::Turn(t)) => {
                    if prepared.is_none() {
                        *prepared = Some(prepare(opts, Some(t)).await?);
                    }
                }
                Some(Inbound::Error(e)) => return Err(refused(Source::Server, e.code(), Some(e.retry_after_s), false, gave_code)),
                Some(Inbound::Envelope(env)) => match env.body {
                    Some(peer_envelope::Body::OpaqueKe2(k)) => break k,
                    Some(peer_envelope::Body::Hangup(h)) => {
                        return Err(refused(Source::Agent, h.reason(), None, false, gave_code));
                    }
                    _ => return Err(Fail::unexpected()),
                },
            },
            ev = next_event(prepared) => match ev {
                Some(Event::LocalCandidate(c)) => {
                    if local_candidates.len() < MAX_PENDING_CANDIDATES {
                        local_candidates.push(c);
                    }
                }
                Some(Event::GatheringComplete) => gathered = true,
                Some(_) => {}
                None => return Err(Fail::hang(ErrorCode::Internal, ConnectError::ConnectFailed)),
            },
            _ = tokio::time::sleep_until(auth_deadline) => {
                return Err(Fail::hang(ErrorCode::ConnectTimeout, ConnectError::NoAnswer));
            }
        }
    };
    if prepared.is_none() {
        // No relay this time (task 2.14 refines this).
        tracing::warn!(
            "session {:?}: no TURN credentials before KE2; trying without relay",
            s.id()
        );
        *prepared = Some(prepare(opts, None).await?);
    }
    let Some(p) = prepared.as_mut() else {
        return Err(Fail::internal("no transport"));
    };
    // Check 1: what the offer claims is what its SDP says (design §6.5).
    let in_sdp = rapport_transport::sdp_fingerprint(&p.offer.sdp)
        .map_err(|_| Fail::internal("own offer has no fingerprint"))?;
    if !bool::from(in_sdp.ct_eq(p.offer.dtls_fingerprint_sha256.as_slice())) {
        return Err(Fail::internal("own offer fingerprint differs from its SDP"));
    }

    // Argon2id takes a few hundred milliseconds: not on the runtime.
    let password = Zeroizing::new(params.password.as_bytes().to_vec());
    let code = params
        .second_factor
        .map(|c| Zeroizing::new(c.as_str().to_owned()));
    let k = key.clone();
    let offer = p.offer.clone();
    let auth = tokio::task::spawn_blocking(move || {
        est.on_ke2(
            &ke2,
            &password,
            &k,
            code.as_ref().map(|c| c.as_str()),
            offer,
        )
    })
    .await
    .map_err(|_| Fail::internal("authentication task failed"))?;
    let auth = match auth {
        Ok(a) => a,
        Err(f) if f.kind == FailureKind::Password => {
            return Err(Fail::hang(
                ErrorCode::AuthFailed,
                ConnectError::WrongPassword,
            ));
        }
        Err(f) => return Err(Fail::hang(f.code, ConnectError::Internal(f.to_string()))),
    };
    let agent_pk = auth.agent_pk;
    let mut channel = auth.channel;
    let mut first = auth.sealed;
    for c in local_candidates.drain(..) {
        first.push(seal(&mut channel, candidate(c))?);
    }
    if gathered {
        first.push(seal(
            &mut channel,
            sealed_payload::Body::IceEnd(IceEndOfCandidates {}),
        )?);
    }
    s.send(peer_envelope::Body::OpaqueKe3(auth.ke3), first)
        .await
        .map_err(Fail::ipc)?;

    // -- WebRTC -------------------------------------------------------------
    progress(Stage::Connecting);
    let mut live = Live {
        channel,
        answer_fp: None,
        remote_candidates: Vec::new(),
        outgoing: Vec::new(),
        early: Vec::new(),
        early_bytes: 0,
        deadline: auth_deadline,
    };
    let mut flush = tokio::time::interval(FLUSH_EVERY);
    loop {
        tokio::select! {
            msg = s.recv() => match msg {
                None => return Err(Fail::quiet(ConnectError::AgentDisconnected)),
                Some(Inbound::Turn(_)) => {}
                Some(Inbound::Error(e)) => return Err(refused(Source::Server, e.code(), Some(e.retry_after_s), true, gave_code)),
                Some(Inbound::Envelope(env)) => match env.body {
                    Some(peer_envelope::Body::Sealed(first)) => {
                        let mut list = vec![first];
                        list.extend(env.piggyback_sealed);
                        for sealed in &list {
                            live.on_sealed(&p.peer, sealed, opts).await?;
                        }
                    }
                    // Before the fingerprint checked out, a signaling hangup
                    // ends the attempt (protocol §6.8).
                    Some(peer_envelope::Body::Hangup(h)) => {
                        return Err(refused(Source::Agent, h.reason(), None, true, gave_code));
                    }
                    _ => return Err(Fail::unexpected()),
                },
            },
            ev = p.events.recv() => {
                let Some(ev) = ev else {
                    return Err(Fail::hang(ErrorCode::IceFailed, ConnectError::ConnectFailed));
                };
                if live.on_event(&p.peer, ev, s.id()).await? {
                    live.flush(s).await?;
                    let Some(agent_fp) = live.answer_fp else {
                        return Err(security("connected before the answer"));
                    };
                    let own_fp = p
                        .peer
                        .local_fingerprint()
                        .await
                        .map_err(|_| Fail::internal("own fingerprint unavailable"))?;
                    return Ok(Done {
                        agent_pk,
                        early: live.early,
                        recovery: Restarter::new(live.channel, own_fp, agent_fp),
                    });
                }
            }
            _ = flush.tick() => {
                live.flush(s).await?;
                if Instant::now() >= live.deadline {
                    return Err(if live.answer_fp.is_none() {
                        Fail::hang(ErrorCode::ConnectTimeout, ConnectError::NoAnswer)
                    } else {
                        Fail::hang(ErrorCode::IceFailed, ConnectError::ConnectFailed)
                    });
                }
            }
        }
    }
}

/// The other side refused or ended the attempt: nothing to hang up.
fn refused(
    from: Source,
    code: ErrorCode,
    retry_after_s: Option<u32>,
    password_ok: bool,
    gave_code: bool,
) -> Fail {
    Fail::quiet(ConnectError::remote(
        from,
        code,
        retry_after_s,
        password_ok,
        gave_code,
    ))
}

/// State once KE3 went out.
struct Live {
    channel: SealedChannel,
    /// From the sealed `Answer`, checked against its SDP.
    answer_fp: Option<[u8; 32]>,
    /// Candidates that came before the `Answer`.
    remote_candidates: Vec<IceCandidate>,
    /// Sealed local candidates waiting for the next flush.
    outgoing: Vec<Sealed>,
    early: Vec<Event>,
    early_bytes: usize,
    /// The authentication deadline until the `Answer`, then the connect
    /// deadline.
    deadline: Instant,
}

impl Live {
    async fn on_sealed(
        &mut self,
        peer: &Peer,
        sealed: &Sealed,
        opts: &ConnectOptions,
    ) -> Result<(), Fail> {
        let body = match self.channel.open(sealed) {
            Ok(b) => b,
            Err(f) => {
                tracing::warn!("sealed message rejected: {f}");
                return Err(Fail::hang(f.code, ConnectError::Remote(f.code)));
            }
        };
        match body {
            sealed_payload::Body::Answer(a) if self.answer_fp.is_none() => {
                // Lengths first (AGENTS.md §5), then check 2: the sealed fingerprint is the one in the SDP.
                if rapport_session::establish::check_description(&a).is_err() {
                    return Err(Fail::hang(
                        ErrorCode::MalformedMessage,
                        ConnectError::Remote(ErrorCode::MalformedMessage),
                    ));
                }
                let Ok(claimed) = <[u8; 32]>::try_from(a.dtls_fingerprint_sha256.as_slice()) else {
                    return Err(security("sealed answer fingerprint is not 32 bytes"));
                };
                match rapport_transport::sdp_fingerprint(&a.sdp) {
                    Ok(in_sdp) if bool::from(in_sdp.ct_eq(&claimed)) => {}
                    _ => return Err(security("answer fingerprint differs from its SDP")),
                }
                if peer.accept_answer(&a.sdp).await.is_err() {
                    // Not the error text: it may quote the SDP.
                    tracing::warn!("answer rejected by the transport");
                    return Err(Fail::hang(
                        ErrorCode::MalformedMessage,
                        ConnectError::Remote(ErrorCode::MalformedMessage),
                    ));
                }
                self.answer_fp = Some(claimed);
                self.deadline = Instant::now() + opts.connect_timeout;
                for c in std::mem::take(&mut self.remote_candidates) {
                    add_candidate(peer, c).await;
                }
                Ok(())
            }
            sealed_payload::Body::IceCandidate(c) => {
                let c = IceCandidate {
                    candidate: c.candidate,
                    sdp_mid: (!c.sdp_mid.is_empty()).then_some(c.sdp_mid),
                    sdp_mline_index: u16::try_from(c.sdp_mline_index).ok(),
                };
                if self.answer_fp.is_some() {
                    add_candidate(peer, c).await;
                } else if self.remote_candidates.len() < MAX_PENDING_CANDIDATES {
                    self.remote_candidates.push(c);
                } else {
                    return Err(Fail::unexpected());
                }
                Ok(())
            }
            sealed_payload::Body::IceEnd(_) => Ok(()),
            // A second answer, or something only C sends.
            _ => {
                tracing::warn!("unexpected sealed message from the agent");
                Err(Fail::unexpected())
            }
        }
    }

    /// Handles a transport event; `Ok(true)` once the connection is up and
    /// verified.
    async fn on_event(
        &mut self,
        peer: &Peer,
        ev: Event,
        sid: &rapport_crypto::SessionId,
    ) -> Result<bool, Fail> {
        match ev {
            Event::LocalCandidate(c) => {
                let s = seal(&mut self.channel, candidate(c))?;
                self.outgoing.push(s);
            }
            Event::GatheringComplete => {
                let s = seal(
                    &mut self.channel,
                    sealed_payload::Body::IceEnd(IceEndOfCandidates {}),
                )?;
                self.outgoing.push(s);
            }
            Event::Connected => {
                let Some(fp) = self.answer_fp else {
                    return Err(security("connected before the answer"));
                };
                // Check 3: the certificate is the one the sealed answer named.
                if peer.verify_remote_fingerprint(&fp).await.is_err() {
                    return Err(security(
                        "DTLS certificate does not match the sealed answer",
                    ));
                }
                tracing::info!("session {sid:?}: connected, DTLS fingerprint verified");
                return Ok(true);
            }
            Event::Data { ref data, .. } => {
                self.early_bytes += data.len();
                if self.early.len() >= EARLY_MAX_MESSAGES || self.early_bytes > EARLY_MAX_BYTES {
                    return Err(security("too much data before the fingerprint check"));
                }
                self.early.push(ev);
            }
            Event::ChannelOpen(_) => self.early.push(ev),
            Event::Failed | Event::Closed => {
                return Err(Fail::hang(
                    ErrorCode::IceFailed,
                    ConnectError::ConnectFailed,
                ));
            }
            // Video before the check is not shown; ICE may recover.
            _ => {}
        }
        Ok(false)
    }

    /// Sends waiting local candidates as one envelope.
    async fn flush(&mut self, s: &mut LocalSession) -> Result<(), Fail> {
        if self.outgoing.is_empty() {
            return Ok(());
        }
        let mut list = std::mem::take(&mut self.outgoing).into_iter();
        let Some(first) = list.next() else {
            return Ok(());
        };
        s.send(peer_envelope::Body::Sealed(first), list.collect())
            .await
            .map_err(Fail::ipc)
    }
}

/// A failed fingerprint check; logged with the session by `connect`.
fn security(why: &'static str) -> Fail {
    Fail::hang(
        ErrorCode::FingerprintMismatch,
        ConnectError::SecurityCheckFailed(why),
    )
}

fn seal(channel: &mut SealedChannel, body: sealed_payload::Body) -> Result<Sealed, Fail> {
    channel
        .seal(body)
        .map_err(|_| Fail::internal("message could not be sealed"))
}

fn candidate(c: IceCandidate) -> sealed_payload::Body {
    sealed_payload::Body::IceCandidate(SealedCandidate {
        candidate: c.candidate,
        sdp_mid: c.sdp_mid.unwrap_or_default(),
        sdp_mline_index: u32::from(c.sdp_mline_index.unwrap_or(0)),
    })
}

async fn add_candidate(peer: &Peer, c: IceCandidate) {
    if peer.add_remote_candidate(c).await.is_err() {
        // Not the error text: it may contain the address.
        tracing::debug!("remote candidate rejected");
    }
}

async fn next_event(p: &mut Option<Prepared>) -> Option<Event> {
    match p {
        Some(p) => p.events.recv().await,
        None => std::future::pending().await,
    }
}

async fn prepare(opts: &ConnectOptions, turn: Option<TurnCredentials>) -> Result<Prepared, Fail> {
    let mut cfg = TransportConfig::new(Role::Controller);
    cfg.udp_addrs = opts.udp_addrs.clone();
    if opts.use_relay
        && let Some(t) = turn
    {
        cfg.ice_servers = ice_servers(t);
    }
    let failed = |_| Fail::internal("transport setup failed");
    let (peer, events) = Peer::new(cfg).await.map_err(failed)?;
    let sdp = peer.create_offer().await.map_err(failed)?;
    let fp = peer.local_fingerprint().await.map_err(failed)?;
    Ok(Prepared {
        peer: Arc::new(peer),
        events,
        offer: SessionDescription {
            sdp,
            dtls_fingerprint_sha256: fp.to_vec(),
        },
    })
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
