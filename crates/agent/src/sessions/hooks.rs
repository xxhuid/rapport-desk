//! Interfaces the session manager leaves to later tasks
//! (`docs/stage2-agent-design.md` §6.4), with the stage 2 defaults.
//!
//! | Interface      | Default here                                   | Real one |
//! |----------------|------------------------------------------------|----------|
//! | [`AccessPolicy`] | allow everyone                                 | 2.7      |
//! | `AuthLimiter`    | `super::limits` (saved, all four dimensions)   | 2.8 (done) |
//! | [`AuditSink`]    | the run log (metadata only)                    | 2.10     |

use rapport_crypto::SessionId;
use rapport_session::establish::FailureKind;

pub use super::limits::{AuthLimiter, Lockout, LockoutKind, Pk};

/// Who may connect at all (allow list, task 2.7). Checked before any
/// authentication (protocol §6.2 step 3).
pub trait AccessPolicy: Send + Sync {
    fn allows(&self, controller_device_id: &str, controller_pk: &Pk) -> bool;
}

/// Stage 2 default: no allow list.
#[derive(Debug, Default)]
pub struct AllowAll;

impl AccessPolicy for AllowAll {
    fn allows(&self, _: &str, _: &Pk) -> bool {
        true
    }
}

/// Why a session ended, for the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndReason {
    /// The controller hung up over the data channel.
    ControllerHangup,
    /// No heartbeat, or the connection failed.
    Lost,
    /// Another controller took over (protocol §6.9).
    TakenOver,
    /// Refused after authentication: someone else is operating.
    InUseByOther,
    /// Authentication failed or the controller gave up before it finished.
    NotAuthenticated,
    /// A DTLS fingerprint did not match (security log).
    FingerprintMismatch,
    /// WebRTC did not connect in time.
    ConnectTimeout,
    /// A local fault or a protocol violation after authentication.
    Error,
    /// The agent shut down.
    Shutdown,
    /// The local user clicked "Disconnect" (security rule 5).
    LocalUser,
}

/// The audit log (task 2.10). Metadata only: never passwords, codes,
/// keys or session content (AGENTS.md §6 rule 6).
pub trait AuditSink: Send + Sync {
    fn auth_failed(&self, session: &SessionId, controller_device_id: &str, kind: FailureKind);
    fn session_started(&self, session: &SessionId, controller_device_id: &str);
    /// `old` was taken over by `new` (protocol §6.9 rule 4).
    fn control_switched(
        &self,
        old: &SessionId,
        old_device: &str,
        new: &SessionId,
        new_device: &str,
    );
    fn session_ended(&self, session: &SessionId, controller_device_id: &str, reason: EndReason);
    /// A lockout started (protocol §6.7).
    fn lockout(&self, lockout: &Lockout);
}

/// Stage 2 default: the run log.
#[derive(Debug, Default)]
pub struct LogAudit;

impl AuditSink for LogAudit {
    fn auth_failed(&self, session: &SessionId, device: &str, kind: FailureKind) {
        tracing::warn!("authentication from {device} failed ({kind:?}), session {session:?}");
    }

    fn session_started(&self, session: &SessionId, device: &str) {
        tracing::info!("remote control by {device} started, session {session:?}");
    }

    fn control_switched(
        &self,
        old: &SessionId,
        old_device: &str,
        new: &SessionId,
        new_device: &str,
    ) {
        tracing::info!(
            "remote control switched from {old_device} ({old:?}) to {new_device} ({new:?})"
        );
    }

    fn session_ended(&self, session: &SessionId, device: &str, reason: EndReason) {
        tracing::info!("remote control by {device} ended ({reason:?}), session {session:?}");
    }

    fn lockout(&self, l: &Lockout) {
        match &l.kind {
            LockoutKind::Controller { device_id, pk } => tracing::warn!(
                "audit: logins from {device_id:?} (key {}) locked for {} s",
                key_fingerprint(pk),
                l.retry_after_s
            ),
            LockoutKind::Global => tracing::warn!(
                "audit: too many failed logins; only trusted devices for {} s",
                l.retry_after_s
            ),
            LockoutKind::SecondFactor => tracing::warn!(
                "audit: too many wrong verification codes; only trusted devices for {} s",
                l.retry_after_s
            ),
        }
    }
}

/// The first 8 bytes of a public key in hex: enough to tell keys apart in
/// a log, and a public key is not a secret anyway.
pub fn key_fingerprint(pk: &Pk) -> String {
    pk[..8].iter().map(|b| format!("{b:02x}")).collect()
}
