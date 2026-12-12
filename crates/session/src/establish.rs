//! Connection establishment: accept, authenticate, and open the sealed
//! channel (`docs/protocol.md` §6.1–§6.3, §6.6, §7;
//! `docs/stage2-agent-design.md` §6.3).
//!
//! Sans-I/O, like the rest of this crate: feed the raw bytes from the
//! `PeerEnvelope`, get back bytes to send or a final result. Both sides live
//! here: the agent (A) in [`AgentEstablish`], the controller (C) in
//! [`ControllerEstablish`].
//!
//! Stage 2 implements OPAQUE (long-term password) with the controller's
//! proof of possession and an optional second factor (TOTP or recovery
//! code), and DEVICE (trusted devices, `docs/stage2-trusted-devices-design.md`
//! §2): signatures checked against keys from local state only. SPAKE2 comes
//! later.
//!
//! Security rules enforced here (`docs/security.md` §10.1):
//! * A counts a failed attempt *before* processing KE1 ([`Attempt`]) and
//!   withdraws it only once everything has passed;
//! * nothing after KE3 is processed before the previous step verified:
//!   `ControllerProof` first, then the second factor if required, then the
//!   `Offer`; anything else ends the attempt. With DEVICE, `DeviceAuth3`
//!   proves possession and replaces both (no proof, no second factor);
//! * the method is fixed by `ConnectAccept` (in the transcript): messages of
//!   another method end the attempt;
//! * after any failure the state machine accepts nothing more and the keys
//!   are dropped (they zeroize on drop);
//! * the transcript uses the raw `ConnectRequest`/`ConnectAccept` bytes as
//!   sent (§7.1).
//!
//! Errors returned to the peer are coarse on purpose (`AUTH_FAILED`; local
//! faults `INTERNAL`); the [`FailureKind`] and `reason` stay local (rate
//! limiting, logs) and never contain secrets.

use std::time::{Duration, Instant};

use prost::Message;
use rapport_crypto::identity::{TranscriptSignature, sign_transcript, verify_transcript};
use rapport_crypto::{
    AgentDeviceAuth, AgentLogin, ControllerDeviceAuth, ControllerLogin, CryptoError, IdentityKey,
    Opener, PasswordRecord, PublicKey, Role, Sealer, SessionId, Signature, Transcript,
};
use rapport_protocol::MAX_MESSAGE_BYTES;
use rapport_protocol::v1::{
    AuthMethod, ConnectAccept, ConnectRequest, ControllerProof, DeviceAuth1, DeviceAuth2,
    DeviceAuth3, ErrorCode, Sealed, SealedPayload, SessionDescription, TotpProof, VersionInfo,
    sealed_payload,
};
use zeroize::{Zeroize, Zeroizing};

/// A drops an attempt that has not authenticated within this time
/// (`docs/protocol.md` §4.5); it leaves room to type a password and a TOTP.
pub const AUTH_TIMEOUT: Duration = Duration::from_secs(60);
/// DTLS fingerprint length (SHA-256).
pub const FINGERPRINT_LEN: usize = 32;
/// An SDP is a few KiB; anything near the sealed payload limit is suspect.
pub const MAX_SDP_LEN: usize = 16 * 1024;

/// What kind of check failed. Local only: the rate limiter counts
/// second-factor failures separately (`docs/security.md` §4.4), and local
/// faults must not count against the user at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// Malformed, out of order, unexpected or undecryptable messages.
    Protocol,
    /// OPAQUE failed: wrong password or a tampered handshake.
    Password,
    /// `ControllerProof` did not verify, or (DEVICE) the controller's
    /// signature or key confirmation in `DeviceAuth3` did not.
    Proof,
    /// The TOTP or recovery code was missing, wrong or already used.
    SecondFactor,
    /// No authentication within [`AUTH_TIMEOUT`].
    Timeout,
    /// A fault on this side (storage, randomness); not the peer's doing.
    Local,
}

/// Why establishment failed. `code` goes to the peer (`Hangup`/
/// `ConnectReject`); `kind` and `reason` stay local.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub code: ErrorCode,
    pub kind: FailureKind,
    pub reason: &'static str,
}

impl Failure {
    fn new(code: ErrorCode, kind: FailureKind, reason: &'static str) -> Self {
        Self { code, kind, reason }
    }

    /// A malformed or out-of-place message.
    fn protocol(code: ErrorCode, reason: &'static str) -> Self {
        Self::new(code, FailureKind::Protocol, reason)
    }

    /// An authentication check failed: `AUTH_FAILED` to the peer.
    fn auth(kind: FailureKind, reason: &'static str) -> Self {
        Self::new(ErrorCode::AuthFailed, kind, reason)
    }

    /// A local fault: `INTERNAL` to the peer (protocol §6.7).
    fn local(reason: &'static str) -> Self {
        Self::new(ErrorCode::Internal, FailureKind::Local, reason)
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.code.as_str_name(), self.reason)
    }
}

impl std::error::Error for Failure {}

pub type Result<T> = std::result::Result<T, Failure>;

/// One counted authentication attempt (`docs/protocol.md` §6.7). The rate
/// limiter hands one out *after* counting a failure; it is consumed by
/// [`AgentEstablish::on_ke1`], so KE1 cannot be processed without one.
/// Dropping it keeps the failure; [`Attempt::succeed`] withdraws it.
pub trait Attempt: Send {
    fn succeed(self: Box<Self>);
}

/// The agent's second factor (TOTP or recovery code). Implementations must
/// persist "used" state (the TOTP step, the redeemed recovery code) before
/// returning `Ok`, so a code cannot be used twice even across a crash
/// (`docs/stage2-agent-design.md` §4.3).
pub trait SecondFactor: Send {
    fn verify(&mut self, code: &str, now_s: u64) -> std::result::Result<(), SecondFactorError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondFactorError {
    /// Wrong, reused or expired code.
    Invalid,
    /// The used state could not be read or saved; refuse rather than allow
    /// reuse. Reported as `INTERNAL`, not counted as a wrong code.
    LocalFault,
}

/// Both directions of the sealed channel after authentication.
pub struct SealedChannel {
    sealer: Sealer,
    opener: Opener,
    dead: bool,
}

impl std::fmt::Debug for SealedChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedChannel")
            .field("dead", &self.dead)
            .finish_non_exhaustive()
    }
}

impl SealedChannel {
    fn new((sealer, opener): (Sealer, Opener)) -> Self {
        Self {
            sealer,
            opener,
            dead: false,
        }
    }

    /// Seals one payload under the next sequence number.
    /// A `TotpProof` code in `body` is zeroized once encoded.
    pub fn seal(&mut self, body: sealed_payload::Body) -> std::result::Result<Sealed, CryptoError> {
        let mut payload = SealedPayload { body: Some(body) };
        let plain = Zeroizing::new(payload.encode_to_vec());
        if let Some(sealed_payload::Body::Totp(t)) = &mut payload.body {
            t.code.zeroize();
        }
        let m = self.sealer.seal(&plain)?;
        Ok(Sealed {
            seq: m.seq,
            ciphertext: m.ciphertext,
        })
    }

    /// Call once the session's DTLS certificate is verified: from then on a
    /// lost sealed message (a gap in `seq`) is accepted, and a message that
    /// does not open is an error the caller drops instead of ending the
    /// session (`rapport_crypto::sealed`, recovery design §5).
    pub fn tolerate_loss(&mut self) {
        self.opener.tolerate_loss();
    }

    /// Whether an error from [`Self::open`] leaves the channel usable.
    pub fn tolerates_loss(&self) -> bool {
        self.opener.tolerates_loss() && !self.dead
    }

    /// Opens the next sealed message. Before [`Self::tolerate_loss`], any
    /// error is final: the channel accepts nothing afterwards
    /// (`docs/protocol.md` §7.3).
    pub fn open(&mut self, sealed: &Sealed) -> Result<sealed_payload::Body> {
        if self.dead {
            return Err(Failure::protocol(
                ErrorCode::SealedDecryptFailed,
                "sealed channel closed",
            ));
        }
        let result = self.try_open(sealed);
        if result.is_err() && !self.opener.tolerates_loss() {
            self.dead = true;
        }
        result
    }

    fn try_open(&mut self, sealed: &Sealed) -> Result<sealed_payload::Body> {
        let plain = self
            .opener
            .open(sealed.seq, &sealed.ciphertext)
            .map_err(|_| {
                Failure::protocol(ErrorCode::SealedDecryptFailed, "sealed message rejected")
            })?;
        let payload = SealedPayload::decode(plain.as_slice()).map_err(|_| {
            Failure::protocol(ErrorCode::SealedDecryptFailed, "malformed sealed payload")
        })?;
        payload.body.ok_or(Failure::protocol(
            ErrorCode::SealedDecryptFailed,
            "empty or unknown sealed payload",
        ))
    }
}

fn decode<M: Message + Default>(bytes: &[u8], what: &'static str) -> Result<M> {
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(Failure::protocol(ErrorCode::MalformedMessage, what));
    }
    M::decode(bytes).map_err(|_| Failure::protocol(ErrorCode::MalformedMessage, what))
}

/// Checks an `Offer`/`Answer` before it is used. Whether the fingerprint
/// matches the SDP's `a=fingerprint` line is checked by the transport layer
/// (`docs/stage2-agent-design.md` §6.3).
pub fn check_description(d: &SessionDescription) -> Result<()> {
    if d.dtls_fingerprint_sha256.len() != FINGERPRINT_LEN {
        return Err(Failure::protocol(
            ErrorCode::FingerprintMismatch,
            "fingerprint is not 32 bytes",
        ));
    }
    if d.sdp.is_empty() || d.sdp.len() > MAX_SDP_LEN {
        return Err(Failure::protocol(
            ErrorCode::MalformedMessage,
            "SDP missing or too long",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Agent (A)
// ---------------------------------------------------------------------------

/// What A learned once authentication completed.
pub struct AgentAuthenticated {
    pub controller_pk: PublicKey,
    /// How the controller authenticated (`OPAQUE` or `DEVICE`).
    pub method: AuthMethod,
    pub offer: SessionDescription,
    pub channel: SealedChannel,
}

impl std::fmt::Debug for AgentAuthenticated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentAuthenticated")
            .field("controller_pk", &self.controller_pk)
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

/// Progress after one sealed message.
#[derive(Debug)]
pub enum AgentProgress {
    NeedMore,
    Authenticated(Box<AgentAuthenticated>),
}

enum AState {
    AwaitKe1 {
        transcript: Transcript,
    },
    AwaitKe3 {
        login: AgentLogin,
        attempt: Box<dyn Attempt>,
    },
    AwaitProof {
        channel: SealedChannel,
        th: rapport_crypto::TranscriptHash,
        attempt: Box<dyn Attempt>,
    },
    AwaitDeviceAuth1 {
        transcript: Transcript,
    },
    AwaitDeviceAuth3 {
        auth: AgentDeviceAuth,
        attempt: Box<dyn Attempt>,
    },
    AwaitSecondFactor {
        channel: SealedChannel,
        attempt: Box<dyn Attempt>,
    },
    AwaitOffer {
        channel: SealedChannel,
        attempt: Box<dyn Attempt>,
    },
    Done,
    Failed(Failure),
}

/// A's side of one connection attempt, from `ConnectAccept` to the
/// authenticated `Offer`.
pub struct AgentEstablish {
    session_id: SessionId,
    agent_pk: PublicKey,
    controller_pk: PublicKey,
    method: AuthMethod,
    second_factor_required: bool,
    deadline: Instant,
    state: AState,
}

impl std::fmt::Debug for AgentEstablish {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentEstablish")
            .field("session_id", &self.session_id)
            .field("controller_pk", &self.controller_pk)
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

/// A parsed `ConnectRequest` with the checks every agent makes first.
#[derive(Debug, Clone)]
pub struct IncomingRequest {
    pub session_id: SessionId,
    pub request: ConnectRequest,
    pub controller_pk: PublicKey,
    /// The raw bytes as received; they go into the transcript.
    pub raw: Vec<u8>,
}

impl IncomingRequest {
    /// Parses the `connect_request` bytes of an envelope addressed to
    /// `my_device_id`. Protocol §6.2 step 1 (major version) comes first,
    /// then the request's own fields; the rest is policy.
    ///
    /// The target ID is checked here too although the signaling server
    /// routes by it: the server is not trusted (defence in depth).
    pub fn parse(session_id: &[u8], raw: &[u8], my_major: u32, my_device_id: &str) -> Result<Self> {
        let session_id = SessionId::from_bytes(session_id).map_err(|_| {
            Failure::protocol(ErrorCode::MalformedMessage, "session ID is not 16 bytes")
        })?;
        let request: ConnectRequest = decode(raw, "ConnectRequest")?;
        match &request.version {
            Some(v) if v.protocol_major == my_major => {}
            _ => {
                return Err(Failure::protocol(
                    ErrorCode::ProtocolUnsupported,
                    "protocol major differs",
                ));
            }
        }
        if request.target_device_id != my_device_id {
            return Err(Failure::protocol(
                ErrorCode::NotAllowed,
                "request is for another device",
            ));
        }
        let controller_pk = PublicKey::from_bytes(&request.controller_pk).map_err(|_| {
            Failure::protocol(ErrorCode::MalformedMessage, "invalid controller key")
        })?;
        Ok(Self {
            session_id,
            request,
            controller_pk,
            raw: raw.to_vec(),
        })
    }
}

impl AgentEstablish {
    /// Accepts `req` with OPAQUE. Returns the state and the `ConnectAccept`
    /// bytes to send; those exact bytes go into the transcript.
    ///
    /// `second_factor_required`: A has TOTP enabled (§6.3).
    ///
    /// A controller that lists methods without OPAQUE is refused with
    /// `AUTH_METHOD_UNAVAILABLE` (an empty list accepts any).
    pub fn accept(
        now: Instant,
        req: &IncomingRequest,
        agent_pk: &PublicKey,
        version: VersionInfo,
        second_factor_required: bool,
    ) -> Result<(Self, Vec<u8>)> {
        Self::accept_with(
            now,
            req,
            agent_pk,
            version,
            AuthMethod::AuthOpaque,
            second_factor_required,
        )
    }

    /// As [`Self::accept`], with the method the agent chose (protocol §6.3,
    /// `docs/stage2-trusted-devices-design.md` §3.4): `OPAQUE`, or `DEVICE`
    /// only when `req.controller_pk` is in A's trusted-device list. DEVICE
    /// takes no second factor (`second_factor_required` is ignored).
    pub fn accept_with(
        now: Instant,
        req: &IncomingRequest,
        agent_pk: &PublicKey,
        version: VersionInfo,
        method: AuthMethod,
        second_factor_required: bool,
    ) -> Result<(Self, Vec<u8>)> {
        if !matches!(method, AuthMethod::AuthOpaque | AuthMethod::AuthDevice) {
            return Err(Failure::local("unsupported authentication method chosen"));
        }
        // An empty list accepts any method, except DEVICE: protocol §6.3
        // rule 2 requires the controller to list it (review of PR #70, L1).
        let preferred = &req.request.preferred_auth;
        let listed = preferred.contains(&method.into());
        let open = preferred.is_empty() && method != AuthMethod::AuthDevice;
        if !listed && !open {
            return Err(Failure::protocol(
                ErrorCode::AuthMethodUnavailable,
                "controller does not offer the chosen method",
            ));
        }
        let accept = ConnectAccept {
            agent_pk: agent_pk.to_bytes().to_vec(),
            version: Some(version),
            auth_method: method.into(),
        }
        .encode_to_vec();
        let transcript = Transcript::new(&req.session_id, &req.raw, &accept)
            .map_err(|_| Failure::local("transcript"))?;
        let state = match method {
            AuthMethod::AuthDevice => AState::AwaitDeviceAuth1 { transcript },
            _ => AState::AwaitKe1 { transcript },
        };
        Ok((
            Self {
                session_id: req.session_id,
                agent_pk: *agent_pk,
                controller_pk: req.controller_pk,
                method,
                second_factor_required: second_factor_required && method == AuthMethod::AuthOpaque,
                deadline: now + AUTH_TIMEOUT,
                state,
            },
            accept,
        ))
    }

    /// The method this attempt uses, as sent in `ConnectAccept`.
    pub fn method(&self) -> AuthMethod {
        self.method
    }

    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// The controller key from the request. Proven only once
    /// [`AgentProgress::Authenticated`] is returned.
    pub fn controller_pk(&self) -> &PublicKey {
        &self.controller_pk
    }

    /// Fails the attempt if it ran past [`AUTH_TIMEOUT`]. Call periodically.
    pub fn check_timeout(&mut self, now: Instant) -> Result<()> {
        if matches!(self.state, AState::Done | AState::Failed(_)) {
            return self.status();
        }
        if now >= self.deadline {
            return Err(self.fail(Failure::auth(
                FailureKind::Timeout,
                "authentication timed out",
            )));
        }
        Ok(())
    }

    fn status(&self) -> Result<()> {
        match &self.state {
            AState::Failed(f) => Err(f.clone()),
            _ => Ok(()),
        }
    }

    /// Records the failure; the state (and any keys in it) is dropped.
    fn fail(&mut self, f: Failure) -> Failure {
        if let AState::Failed(first) = &self.state {
            return first.clone();
        }
        self.state = AState::Failed(f.clone());
        f
    }

    fn unexpected(&mut self, what: &'static str) -> Failure {
        if let AState::Failed(first) = &self.state {
            return first.clone();
        }
        self.fail(Failure::auth(FailureKind::Protocol, what))
    }

    /// Handles `opaque_ke1`. `attempt` proves a failure was counted first.
    /// Returns the `opaque_ke2` bytes to send.
    pub fn on_ke1(
        &mut self,
        now: Instant,
        record: &PasswordRecord,
        ke1: &[u8],
        attempt: Box<dyn Attempt>,
    ) -> Result<Vec<u8>> {
        self.check_timeout(now)?;
        let AState::AwaitKe1 { .. } = &self.state else {
            return Err(self.unexpected("KE1 out of order"));
        };
        let AState::AwaitKe1 { transcript } = std::mem::replace(&mut self.state, AState::Done)
        else {
            unreachable!("checked above");
        };
        match AgentLogin::start(record, &self.agent_pk, transcript, ke1) {
            Ok((login, ke2)) => {
                self.state = AState::AwaitKe3 { login, attempt };
                Ok(ke2)
            }
            // The attempt is dropped: the failure stays counted.
            Err(CryptoError::AuthFailed) => {
                Err(self.fail(Failure::auth(FailureKind::Protocol, "KE1 rejected")))
            }
            Err(_) => Err(self.fail(Failure::local("local password record unusable"))),
        }
    }

    /// Handles `opaque_ke3`; the sealed messages that come with it (and
    /// after it) go to [`AgentEstablish::on_sealed`] in order.
    pub fn on_ke3(&mut self, now: Instant, ke3: &[u8]) -> Result<()> {
        self.check_timeout(now)?;
        let AState::AwaitKe3 { .. } = &self.state else {
            return Err(self.unexpected("KE3 out of order"));
        };
        let AState::AwaitKe3 { login, attempt } = std::mem::replace(&mut self.state, AState::Done)
        else {
            unreachable!("checked above");
        };
        match login.finish(ke3) {
            Ok(keys) => {
                let th = keys.transcript_hash();
                self.state = AState::AwaitProof {
                    channel: SealedChannel::new(keys.into_channel(Role::Agent)),
                    th,
                    attempt,
                };
                Ok(())
            }
            Err(_) => Err(self.fail(Failure::auth(FailureKind::Password, "KE3 rejected"))),
        }
    }

    /// Handles `device_auth1` (DEVICE). `attempt` proves a failure was
    /// counted first; `agent_key` is this device's key (it must match the
    /// `agent_pk` in `ConnectAccept`). Returns the `DeviceAuth2` bytes.
    pub fn on_device_auth1(
        &mut self,
        now: Instant,
        agent_key: &IdentityKey,
        raw: &[u8],
        attempt: Box<dyn Attempt>,
    ) -> Result<Vec<u8>> {
        self.check_timeout(now)?;
        let AState::AwaitDeviceAuth1 { .. } = &self.state else {
            return Err(self.unexpected("DeviceAuth1 out of order"));
        };
        if agent_key.public_key() != self.agent_pk {
            return Err(self.fail(Failure::local("device key differs from ConnectAccept")));
        }
        let msg: DeviceAuth1 = match decode(raw, "DeviceAuth1") {
            Ok(m) => m,
            Err(f) => return Err(self.fail(f)),
        };
        let AState::AwaitDeviceAuth1 { transcript } =
            std::mem::replace(&mut self.state, AState::Done)
        else {
            unreachable!("checked above");
        };
        match AgentDeviceAuth::respond(agent_key, transcript, &msg.ephemeral_pk) {
            Ok((auth, reply)) => {
                self.state = AState::AwaitDeviceAuth3 { auth, attempt };
                Ok(DeviceAuth2 {
                    ephemeral_pk: reply.ephemeral_pk.to_vec(),
                    signature: reply.signature.to_bytes().to_vec(),
                    confirm_mac: reply.confirm_mac.to_vec(),
                }
                .encode_to_vec())
            }
            // The attempt is dropped: the failure stays counted.
            Err(CryptoError::AuthFailed) => {
                Err(self.fail(Failure::auth(FailureKind::Protocol, "DeviceAuth1 rejected")))
            }
            Err(_) => Err(self.fail(Failure::local("DEVICE response"))),
        }
    }

    /// Handles `device_auth3` (DEVICE). `trusted_pk` is the controller key
    /// **from A's own trusted-device list**, never from the request; it must
    /// be the key the request named. The `Offer` follows in
    /// [`AgentEstablish::on_sealed`].
    pub fn on_device_auth3(
        &mut self,
        now: Instant,
        trusted_pk: &PublicKey,
        raw: &[u8],
    ) -> Result<()> {
        self.check_timeout(now)?;
        let AState::AwaitDeviceAuth3 { .. } = &self.state else {
            return Err(self.unexpected("DeviceAuth3 out of order"));
        };
        if *trusted_pk != self.controller_pk {
            return Err(self.fail(Failure::local("trusted key differs from the request")));
        }
        let msg: DeviceAuth3 = match decode(raw, "DeviceAuth3") {
            Ok(m) => m,
            Err(f) => return Err(self.fail(f)),
        };
        let AState::AwaitDeviceAuth3 { auth, attempt } =
            std::mem::replace(&mut self.state, AState::Done)
        else {
            unreachable!("checked above");
        };
        match auth.finish(trusted_pk, &msg.signature, &msg.confirm_mac) {
            Ok(keys) => {
                self.state = AState::AwaitOffer {
                    channel: SealedChannel::new(keys.into_channel(Role::Agent)),
                    attempt,
                };
                Ok(())
            }
            Err(_) => Err(self.fail(Failure::auth(
                FailureKind::Proof,
                "DeviceAuth3 does not verify",
            ))),
        }
    }

    /// Handles one sealed message from C before the session is established:
    /// `ControllerProof`, then `TotpProof` when required, then `Offer`.
    pub fn on_sealed(
        &mut self,
        now: Instant,
        now_s: u64,
        sealed: &Sealed,
        second_factor: Option<&mut dyn SecondFactor>,
    ) -> Result<AgentProgress> {
        self.check_timeout(now)?;
        match std::mem::replace(&mut self.state, AState::Done) {
            AState::AwaitProof {
                mut channel,
                th,
                attempt,
            } => {
                let body = match channel.open(sealed) {
                    Ok(b) => b,
                    Err(f) => return Err(self.fail(f)),
                };
                let sealed_payload::Body::ControllerProof(proof) = body else {
                    return Err(self.fail(Failure::auth(
                        FailureKind::Protocol,
                        "first sealed message is not ControllerProof",
                    )));
                };
                let valid = Signature::from_bytes(&proof.signature).is_ok_and(|sig| {
                    verify_transcript(
                        &self.controller_pk,
                        TranscriptSignature::ControllerPossession,
                        &th,
                        &sig,
                    )
                    .is_ok()
                });
                if !valid {
                    return Err(self.fail(Failure::auth(
                        FailureKind::Proof,
                        "ControllerProof does not verify",
                    )));
                }
                self.state = if self.second_factor_required {
                    AState::AwaitSecondFactor { channel, attempt }
                } else {
                    AState::AwaitOffer { channel, attempt }
                };
                Ok(AgentProgress::NeedMore)
            }
            AState::AwaitSecondFactor {
                mut channel,
                attempt,
            } => {
                let body = match channel.open(sealed) {
                    Ok(b) => b,
                    Err(f) => return Err(self.fail(f)),
                };
                let sealed_payload::Body::Totp(TotpProof { code }) = body else {
                    return Err(self.fail(Failure::auth(
                        FailureKind::SecondFactor,
                        "second factor missing",
                    )));
                };
                let code = Zeroizing::new(code);
                let Some(sf) = second_factor else {
                    return Err(
                        self.fail(Failure::local("second factor required but not available"))
                    );
                };
                match sf.verify(&code, now_s) {
                    Ok(()) => {
                        self.state = AState::AwaitOffer { channel, attempt };
                        Ok(AgentProgress::NeedMore)
                    }
                    Err(SecondFactorError::Invalid) => Err(self.fail(Failure::auth(
                        FailureKind::SecondFactor,
                        "second factor invalid",
                    ))),
                    // INTERNAL (protocol §6.7, design §4.3), and not a wrong
                    // code: it must not count against the TOTP limit.
                    Err(SecondFactorError::LocalFault) => Err(self.fail(Failure::local(
                        "second factor state could not be read or saved",
                    ))),
                }
            }
            AState::AwaitOffer {
                mut channel,
                attempt,
            } => {
                let body = match channel.open(sealed) {
                    Ok(b) => b,
                    Err(f) => return Err(self.fail(f)),
                };
                let sealed_payload::Body::Offer(offer) = body else {
                    return Err(self.fail(Failure::auth(FailureKind::Protocol, "expected Offer")));
                };
                if let Err(f) = check_description(&offer) {
                    return Err(self.fail(f));
                }
                // Everything verified: withdraw the counted failure.
                attempt.succeed();
                Ok(AgentProgress::Authenticated(Box::new(AgentAuthenticated {
                    controller_pk: self.controller_pk,
                    method: self.method,
                    offer,
                    channel,
                })))
            }
            AState::Failed(f) => {
                self.state = AState::Failed(f.clone());
                Err(f)
            }
            other => {
                self.state = other;
                Err(self.unexpected("sealed message before authentication"))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Controller (C)
// ---------------------------------------------------------------------------

enum CState {
    AwaitAccept,
    Accepted {
        transcript: Transcript,
        agent_pk: PublicKey,
        method: AuthMethod,
    },
    AwaitKe2 {
        login: Box<ControllerLogin>,
        agent_pk: PublicKey,
    },
    AwaitDeviceAuth2 {
        auth: Box<ControllerDeviceAuth>,
        agent_pk: PublicKey,
    },
    Done,
    Failed(Failure),
}

/// What C learned from `ConnectAccept`. `agent_pk` is **not proven** yet:
/// a new device's key goes into the address book only from
/// [`ControllerAuthenticated::agent_pk`] (protocol §2.4), otherwise a
/// relay that swapped it would poison the address book.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    pub agent_pk: PublicKey,
    pub method: AuthMethod,
}

/// Why C stops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControllerFailure {
    /// The agent's key differs from the pinned one (§2.4): stop and ask the
    /// user. Carries the new key's bytes to show its fingerprint.
    IdentityChanged {
        offered: [u8; 32],
    },
    Other(Failure),
}

/// C's result once KE2 checked out.
pub struct ControllerAuthenticated {
    /// The agent key OPAQUE was bound to; record it in the address book now
    /// (first connection) and not earlier.
    pub agent_pk: PublicKey,
    /// `opaque_ke3`, sent with `sealed` as `piggyback_sealed`.
    pub ke3: Vec<u8>,
    /// `ControllerProof`, optional `TotpProof`, `Offer`, in order.
    pub sealed: Vec<Sealed>,
    pub channel: SealedChannel,
}

impl std::fmt::Debug for ControllerAuthenticated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControllerAuthenticated")
            .field("agent_pk", &self.agent_pk)
            .field("sealed", &self.sealed.len())
            .finish_non_exhaustive()
    }
}

/// C's result once `DeviceAuth2` checked out (DEVICE).
pub struct DeviceAuthenticated {
    /// The pinned agent key the agent's signature verified against.
    pub agent_pk: PublicKey,
    /// `DeviceAuth3`, sent with `sealed` as `piggyback_sealed`.
    pub device_auth3: Vec<u8>,
    /// The `Offer`.
    pub sealed: Vec<Sealed>,
    pub channel: SealedChannel,
}

impl std::fmt::Debug for DeviceAuthenticated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceAuthenticated")
            .field("agent_pk", &self.agent_pk)
            .field("sealed", &self.sealed.len())
            .finish_non_exhaustive()
    }
}

/// C's side of one connection attempt.
pub struct ControllerEstablish {
    session_id: SessionId,
    request: Vec<u8>,
    preferred: Vec<AuthMethod>,
    state: CState,
}

impl std::fmt::Debug for ControllerEstablish {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControllerEstablish")
            .field("session_id", &self.session_id)
            .finish_non_exhaustive()
    }
}

impl ControllerEstablish {
    /// Starts a connection to `target_device_id` with a fresh session ID.
    /// Returns the state and the `ConnectRequest` bytes to send.
    pub fn new(
        controller_pk: &PublicKey,
        target_device_id: &str,
        version: VersionInfo,
    ) -> Result<(Self, Vec<u8>)> {
        let session_id = SessionId::random().map_err(|_| Failure::local("random session ID"))?;
        Ok(Self::with_session_id(
            session_id,
            controller_pk,
            target_device_id,
            version,
        ))
    }

    /// As [`Self::new`], with a session ID chosen elsewhere: the local
    /// agent picks it when the controller talks through IPC
    /// (`docs/stage2-ipc-design.md` §4.2).
    pub fn with_session_id(
        session_id: SessionId,
        controller_pk: &PublicKey,
        target_device_id: &str,
        version: VersionInfo,
    ) -> (Self, Vec<u8>) {
        Self::with_preferred_auth(
            session_id,
            controller_pk,
            target_device_id,
            version,
            &[AuthMethod::AuthOpaque],
        )
    }

    /// As [`Self::with_session_id`], offering `preferred` in order: `[DEVICE,
    /// OPAQUE]` for an agent that trusts this controller, `[OPAQUE]`
    /// otherwise. The agent's choice must be one of them.
    pub fn with_preferred_auth(
        session_id: SessionId,
        controller_pk: &PublicKey,
        target_device_id: &str,
        version: VersionInfo,
        preferred: &[AuthMethod],
    ) -> (Self, Vec<u8>) {
        let request = ConnectRequest {
            target_device_id: target_device_id.to_owned(),
            controller_pk: controller_pk.to_bytes().to_vec(),
            version: Some(version),
            preferred_auth: preferred.iter().map(|m| (*m).into()).collect(),
            resume_session_id: Vec::new(),
        }
        .encode_to_vec();
        (
            Self {
                session_id,
                request: request.clone(),
                preferred: preferred.to_vec(),
                state: CState::AwaitAccept,
            },
            request,
        )
    }

    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    fn fail(&mut self, f: Failure) -> ControllerFailure {
        self.state = CState::Failed(f.clone());
        ControllerFailure::Other(f)
    }

    /// Handles `ConnectAccept` (raw bytes as received). `pinned` is the
    /// agent key from the address book, if this device was seen before.
    pub fn on_accept(
        &mut self,
        raw: &[u8],
        pinned: Option<&PublicKey>,
        my_major: u32,
    ) -> std::result::Result<Accepted, ControllerFailure> {
        if !matches!(self.state, CState::AwaitAccept) {
            return Err(self.fail(Failure::auth(
                FailureKind::Protocol,
                "ConnectAccept out of order",
            )));
        }
        let accept: ConnectAccept = match decode(raw, "ConnectAccept") {
            Ok(a) => a,
            Err(f) => return Err(self.fail(f)),
        };
        let Ok(agent_pk) = PublicKey::from_bytes(&accept.agent_pk) else {
            return Err(self.fail(Failure::protocol(
                ErrorCode::MalformedMessage,
                "invalid agent key",
            )));
        };
        if pinned.is_some_and(|p| *p != agent_pk) {
            self.state = CState::Failed(Failure::protocol(
                ErrorCode::IdentityChanged,
                "agent key changed",
            ));
            return Err(ControllerFailure::IdentityChanged {
                offered: agent_pk.to_bytes(),
            });
        }
        if accept.version.as_ref().map(|v| v.protocol_major) != Some(my_major) {
            return Err(self.fail(Failure::protocol(
                ErrorCode::ProtocolUnsupported,
                "protocol major differs",
            )));
        }
        let method = accept.auth_method();
        if !matches!(method, AuthMethod::AuthOpaque | AuthMethod::AuthDevice)
            || !self.preferred.contains(&method)
        {
            return Err(self.fail(Failure::protocol(
                ErrorCode::AuthMethodUnavailable,
                "agent chose a method this controller did not offer",
            )));
        }
        // DEVICE checks the agent's signature against the pinned key; there
        // is nothing to check it against without one.
        if method == AuthMethod::AuthDevice && pinned.is_none() {
            return Err(self.fail(Failure::protocol(
                ErrorCode::AuthMethodUnavailable,
                "DEVICE without a pinned agent key",
            )));
        }
        let transcript = match Transcript::new(&self.session_id, &self.request, raw) {
            Ok(t) => t,
            Err(_) => return Err(self.fail(Failure::local("transcript"))),
        };
        self.state = CState::Accepted {
            transcript,
            agent_pk,
            method,
        };
        Ok(Accepted { agent_pk, method })
    }

    /// Starts OPAQUE with the user's password. Returns `opaque_ke1`.
    pub fn start_password(&mut self, password: &[u8]) -> Result<Vec<u8>> {
        let CState::Accepted {
            method: AuthMethod::AuthOpaque,
            ..
        } = &self.state
        else {
            if let CState::Failed(f) = &self.state {
                return Err(f.clone());
            }
            let f = Failure::auth(FailureKind::Protocol, "password without OPAQUE accepted");
            self.state = CState::Failed(f.clone());
            return Err(f);
        };
        let CState::Accepted {
            transcript,
            agent_pk,
            ..
        } = std::mem::replace(&mut self.state, CState::Done)
        else {
            unreachable!("checked above");
        };
        match ControllerLogin::start(password, transcript) {
            Ok((login, ke1)) => {
                self.state = CState::AwaitKe2 {
                    login: Box::new(login),
                    agent_pk,
                };
                Ok(ke1)
            }
            Err(_) => {
                let f = Failure::local("password rejected locally");
                self.state = CState::Failed(f.clone());
                Err(f)
            }
        }
    }

    /// Starts DEVICE once the agent chose it. Returns the `DeviceAuth1`
    /// bytes.
    pub fn start_device(&mut self) -> Result<Vec<u8>> {
        let CState::Accepted {
            method: AuthMethod::AuthDevice,
            ..
        } = &self.state
        else {
            if let CState::Failed(f) = &self.state {
                return Err(f.clone());
            }
            let f = Failure::auth(FailureKind::Protocol, "DEVICE without DEVICE accepted");
            self.state = CState::Failed(f.clone());
            return Err(f);
        };
        let CState::Accepted {
            transcript,
            agent_pk,
            ..
        } = std::mem::replace(&mut self.state, CState::Done)
        else {
            unreachable!("checked above");
        };
        match ControllerDeviceAuth::start(transcript) {
            Ok((auth, e_c)) => {
                self.state = CState::AwaitDeviceAuth2 {
                    auth: Box::new(auth),
                    agent_pk,
                };
                Ok(DeviceAuth1 {
                    ephemeral_pk: e_c.to_vec(),
                }
                .encode_to_vec())
            }
            Err(_) => {
                let f = Failure::local("DEVICE start");
                self.state = CState::Failed(f.clone());
                Err(f)
            }
        }
    }

    /// Handles `device_auth2` (DEVICE). On success returns `DeviceAuth3`
    /// and the sealed `offer`. A signature that does not verify against the
    /// pinned agent key is `AUTH_FAILED`: do **not** fall back to a password
    /// (`docs/stage2-trusted-devices-design.md` §2.3).
    pub fn on_device_auth2(
        &mut self,
        raw: &[u8],
        controller_key: &IdentityKey,
        offer: SessionDescription,
    ) -> Result<DeviceAuthenticated> {
        let fail = |state: &mut CState, f: Failure| {
            *state = CState::Failed(f.clone());
            f
        };
        let CState::AwaitDeviceAuth2 { .. } = &self.state else {
            if let CState::Failed(f) = &self.state {
                return Err(f.clone());
            }
            return Err(fail(
                &mut self.state,
                Failure::auth(FailureKind::Protocol, "DeviceAuth2 out of order"),
            ));
        };
        if let Err(f) = check_description(&offer) {
            return Err(fail(&mut self.state, f));
        }
        let msg: DeviceAuth2 = match decode(raw, "DeviceAuth2") {
            Ok(m) => m,
            Err(f) => return Err(fail(&mut self.state, f)),
        };
        let CState::AwaitDeviceAuth2 { auth, agent_pk } =
            std::mem::replace(&mut self.state, CState::Done)
        else {
            unreachable!("checked above");
        };
        let fin = match auth.finish(
            controller_key,
            &agent_pk,
            &msg.ephemeral_pk,
            &msg.signature,
            &msg.confirm_mac,
        ) {
            Ok(f) => f,
            Err(CryptoError::AuthFailed) => {
                return Err(fail(
                    &mut self.state,
                    Failure::auth(
                        FailureKind::Proof,
                        "agent's DEVICE signature does not verify",
                    ),
                ));
            }
            Err(_) => return Err(fail(&mut self.state, Failure::local("DEVICE finish"))),
        };
        let device_auth3 = DeviceAuth3 {
            signature: fin.signature.to_bytes().to_vec(),
            confirm_mac: fin.confirm_mac.to_vec(),
        }
        .encode_to_vec();
        let mut channel = SealedChannel::new(fin.keys.into_channel(Role::Controller));
        let sealed = match channel.seal(sealed_payload::Body::Offer(offer)) {
            Ok(s) => vec![s],
            Err(_) => return Err(fail(&mut self.state, Failure::local("seal"))),
        };
        Ok(DeviceAuthenticated {
            agent_pk,
            device_auth3,
            sealed,
            channel,
        })
    }

    /// Handles `opaque_ke2`. On success returns KE3 and the first sealed
    /// messages: `ControllerProof`, the second factor if given, and `offer`.
    /// A wrong password shows up here as `AUTH_FAILED`.
    pub fn on_ke2(
        &mut self,
        ke2: &[u8],
        password: &[u8],
        controller_key: &IdentityKey,
        second_factor: Option<&str>,
        offer: SessionDescription,
    ) -> Result<ControllerAuthenticated> {
        if let Err(f) = check_description(&offer) {
            self.state = CState::Failed(f.clone());
            return Err(f);
        }
        let second_factor = second_factor.map(|c| Zeroizing::new(c.to_owned()));
        self.on_ke2_with(
            ke2,
            password,
            |proof, _th| {
                let mut bodies = vec![sealed_payload::Body::ControllerProof(ControllerProof {
                    signature: proof.to_bytes().to_vec(),
                })];
                if let Some(code) = &second_factor {
                    // This copy is zeroized by `SealedChannel::seal`.
                    bodies.push(sealed_payload::Body::Totp(TotpProof {
                        code: code.as_str().to_owned(),
                    }));
                }
                bodies.push(sealed_payload::Body::Offer(offer));
                bodies
            },
            controller_key,
        )
    }

    /// [`ControllerEstablish::on_ke2`] with the sealed messages built by
    /// `bodies` from the possession proof (tests craft malformed sequences).
    fn on_ke2_with(
        &mut self,
        ke2: &[u8],
        password: &[u8],
        bodies: impl FnOnce(Signature, &rapport_crypto::TranscriptHash) -> Vec<sealed_payload::Body>,
        controller_key: &IdentityKey,
    ) -> Result<ControllerAuthenticated> {
        let CState::AwaitKe2 { .. } = &self.state else {
            if let CState::Failed(f) = &self.state {
                return Err(f.clone());
            }
            let f = Failure::auth(FailureKind::Protocol, "KE2 out of order");
            self.state = CState::Failed(f.clone());
            return Err(f);
        };
        let CState::AwaitKe2 { login, agent_pk } = std::mem::replace(&mut self.state, CState::Done)
        else {
            unreachable!("checked above");
        };
        let fail = |state: &mut CState, f: Failure| {
            *state = CState::Failed(f.clone());
            f
        };
        let (ke3, keys) = match login.finish(password, &agent_pk, ke2) {
            Ok(v) => v,
            Err(_) => {
                return Err(fail(
                    &mut self.state,
                    Failure::auth(FailureKind::Password, "wrong password or tampered KE2"),
                ));
            }
        };
        let th = keys.transcript_hash();
        let proof = sign_transcript(
            controller_key,
            TranscriptSignature::ControllerPossession,
            &th,
        );
        let mut channel = SealedChannel::new(keys.into_channel(Role::Controller));
        let mut bodies = bodies(proof, &th).into_iter();
        let mut sealed = Vec::with_capacity(bodies.len());
        while let Some(b) = bodies.next() {
            match channel.seal(b) {
                Ok(s) => sealed.push(s),
                Err(_) => {
                    // Wipe a code that was not sealed yet.
                    for mut rest in bodies {
                        if let sealed_payload::Body::Totp(t) = &mut rest {
                            t.code.zeroize();
                        }
                    }
                    return Err(fail(&mut self.state, Failure::local("seal")));
                }
            }
        }
        Ok(ControllerAuthenticated {
            agent_pk,
            ke3,
            sealed,
            channel,
        })
    }
}

#[cfg(test)]
mod tests;
