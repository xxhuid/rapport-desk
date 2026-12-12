//! Interfaces the session manager leaves to later tasks
//! (`docs/stage2-agent-design.md` §6.4), with the stage 2 defaults.
//!
//! | Interface      | Default here                                   | Real one |
//! |----------------|------------------------------------------------|----------|
//! | [`AccessPolicy`] | allow everyone                                 | 2.7      |
//! | `AuthLimiter`    | `super::limits` (saved, all four dimensions)   | 2.8 (done) |
//! | [`AuditSink`]    | `crate::audit::AuditLog` (run log in tests)    | 2.10 (done) |

use rapport_crypto::SessionId;
use rapport_protocol::audit;
use rapport_protocol::v1::AuditLogPage;
use rapport_session::establish::FailureKind;
use tokio::sync::mpsc;

use crate::audit::{AuditError, AuditLog};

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

/// The audit log (task 2.10, `docs/stage2-audit-design.md`). Metadata
/// only: the events have no field for passwords, codes, keys or session
/// content (AGENTS.md §6 rule 6).
pub trait AuditSink: Send + Sync {
    /// Writes one record. An error means it is not on disk: a session
    /// that cannot be recorded must not start (design §3.2).
    fn record(&self, event: audit::Event) -> Result<(), AuditError>;
    /// A request a lockout refused before authentication (counted only).
    fn refused(&self) {}
    /// The agent stops.
    fn stop(&self) {}
    /// Signals failed writes (for the tray), once.
    fn problems(&self) -> Option<mpsc::Receiver<()>> {
        None
    }
    /// For the settings page (`GetAuditLog`).
    fn page(&self, _before_seq: u64, _limit: u32) -> AuditLogPage {
        AuditLogPage::default()
    }
}

impl AuditSink for AuditLog {
    fn record(&self, event: audit::Event) -> Result<(), AuditError> {
        AuditLog::record(self, event)
    }

    fn refused(&self) {
        AuditLog::refused(self);
    }

    fn stop(&self) {
        AuditLog::stop(self);
    }

    fn problems(&self) -> Option<mpsc::Receiver<()>> {
        AuditLog::problems(self)
    }

    fn page(&self, before_seq: u64, limit: u32) -> AuditLogPage {
        AuditLog::page(self, before_seq, limit)
    }
}

/// Tests: the run log only.
#[derive(Debug, Default)]
pub struct LogAudit;

impl AuditSink for LogAudit {
    fn record(&self, event: audit::Event) -> Result<(), AuditError> {
        tracing::info!("audit: {event:?}");
        Ok(())
    }
}

/// Tests: keeps the events; `fail` makes every write fail.
#[cfg(test)]
#[derive(Debug, Default)]
pub struct MemoryAudit {
    pub events: std::sync::Mutex<Vec<audit::Event>>,
    pub fail: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
impl MemoryAudit {
    pub fn events(&self) -> Vec<audit::Event> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[cfg(test)]
impl AuditSink for MemoryAudit {
    fn record(&self, event: audit::Event) -> Result<(), AuditError> {
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(AuditError::Unavailable);
        }
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event);
        Ok(())
    }
}

/// The session ID as the log writes it.
pub fn session_hex(id: &SessionId) -> String {
    audit::hex(id.as_bytes())
}

impl EndReason {
    pub fn audit(self) -> audit::EndReason {
        match self {
            EndReason::ControllerHangup => audit::EndReason::ControllerHangup,
            EndReason::Lost => audit::EndReason::Lost,
            EndReason::TakenOver => audit::EndReason::TakenOver,
            EndReason::FingerprintMismatch => audit::EndReason::FingerprintMismatch,
            EndReason::ConnectTimeout => audit::EndReason::ConnectTimeout,
            EndReason::Shutdown => audit::EndReason::Shutdown,
            EndReason::LocalUser => audit::EndReason::LocalUser,
            // Not seen for sessions that started.
            EndReason::InUseByOther | EndReason::NotAuthenticated | EndReason::Error => {
                audit::EndReason::Error
            }
        }
    }
}

pub fn fail_kind(kind: FailureKind) -> audit::FailKind {
    match kind {
        FailureKind::Protocol => audit::FailKind::Protocol,
        FailureKind::Password => audit::FailKind::Password,
        FailureKind::Proof => audit::FailKind::Proof,
        FailureKind::SecondFactor => audit::FailKind::SecondFactor,
        FailureKind::Timeout => audit::FailKind::Timeout,
        FailureKind::Local => audit::FailKind::LocalFault,
    }
}

/// The record for a lockout that just started.
pub fn lockout_event(l: &Lockout) -> audit::Event {
    let (kind, controller) = match &l.kind {
        LockoutKind::Controller { device_id, pk } => (
            audit::LockoutKind::Controller,
            Some(audit::Peer::new(device_id, pk, None, None)),
        ),
        LockoutKind::Global => (audit::LockoutKind::Global, None),
        LockoutKind::SecondFactor => (audit::LockoutKind::SecondFactor, None),
    };
    audit::Event::Lockout {
        kind,
        controller,
        duration_s: u64::from(l.retry_after_s),
    }
}

/// Writes a record that nothing depends on: a failure is logged (and
/// signalled by the sink) but changes nothing else.
pub fn note(audit: &dyn AuditSink, event: audit::Event) {
    let _ = audit.record(event);
}
