//! Interfaces the session manager leaves to later tasks
//! (`docs/stage2-agent-design.md` §6.4), with the stage 2 defaults.
//!
//! | Interface      | Default here                                   | Real one |
//! |----------------|------------------------------------------------|----------|
//! | [`AccessPolicy`] | allow everyone                                 | 2.7      |
//! | [`AuthLimiter`]  | in memory: 5 failures per controller key lock it for 15 minutes | 2.8 |
//! | [`AuditSink`]    | the run log (metadata only)                    | 2.10     |

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rapport_crypto::SessionId;
use rapport_crypto::identity::PUBLIC_KEY_LEN;
use rapport_session::establish::{Attempt, FailureKind};

type Pk = [u8; PUBLIC_KEY_LEN];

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

/// Counts failed authentications (protocol §6.7, task 2.8).
pub trait AuthLimiter: Send + Sync {
    /// `Err(retry_after_s)` while the controller is locked out.
    fn check(&self, controller_pk: &Pk, now: Instant) -> Result<(), u32>;
    /// Counts a failure *now* and returns the attempt that withdraws it on
    /// success (`establish::Attempt`). Dropping the attempt keeps it.
    fn begin_attempt(&self, controller_pk: &Pk, now: Instant) -> Box<dyn Attempt>;
}

/// Consecutive failures before a controller key is locked out.
pub const MAX_FAILURES: u32 = 5;
pub const LOCKOUT: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, Default)]
struct Entry {
    failures: u32,
    locked_until: Option<Instant>,
}

/// The stage 2 limiter: per controller key, in memory (a restart forgets
/// it; task 2.8 persists it and adds the other dimensions).
#[derive(Debug, Default, Clone)]
pub struct MemoryLimiter {
    inner: Arc<Mutex<HashMap<Pk, Entry>>>,
}

impl MemoryLimiter {
    fn lock(&self) -> MutexGuard<'_, HashMap<Pk, Entry>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl AuthLimiter for MemoryLimiter {
    fn check(&self, controller_pk: &Pk, now: Instant) -> Result<(), u32> {
        let mut map = self.lock();
        let Some(e) = map.get_mut(controller_pk) else {
            return Ok(());
        };
        match e.locked_until {
            Some(until) if now < until => {
                let left = until.saturating_duration_since(now).as_secs();
                Err(u32::try_from(left.max(1)).unwrap_or(u32::MAX))
            }
            Some(_) => {
                // The lockout is over; the next failure locks again at once.
                e.locked_until = None;
                e.failures = MAX_FAILURES - 1;
                Ok(())
            }
            None => Ok(()),
        }
    }

    fn begin_attempt(&self, controller_pk: &Pk, now: Instant) -> Box<dyn Attempt> {
        let mut map = self.lock();
        let e = map.entry(*controller_pk).or_default();
        e.failures = e.failures.saturating_add(1);
        if e.failures >= MAX_FAILURES {
            e.locked_until = Some(now + LOCKOUT);
        }
        Box::new(MemoryAttempt {
            limiter: self.clone(),
            controller_pk: *controller_pk,
        })
    }
}

struct MemoryAttempt {
    limiter: MemoryLimiter,
    controller_pk: Pk,
}

impl Attempt for MemoryAttempt {
    fn succeed(self: Box<Self>) {
        // A success clears the streak ("consecutive failures").
        self.limiter.lock().remove(&self.controller_pk);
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_failures_lock_and_success_clears() {
        let l = MemoryLimiter::default();
        let t0 = Instant::now();
        let pk = [1; 32];
        for _ in 0..MAX_FAILURES - 1 {
            assert_eq!(l.check(&pk, t0), Ok(()));
            drop(l.begin_attempt(&pk, t0));
        }
        assert_eq!(l.check(&pk, t0), Ok(()));
        // A success in between resets the streak.
        l.begin_attempt(&pk, t0).succeed();
        for _ in 0..MAX_FAILURES {
            drop(l.begin_attempt(&pk, t0));
        }
        let left = l.check(&pk, t0).unwrap_err();
        assert!(left > 14 * 60 && left <= 15 * 60, "{left}");
        // Other controllers are not affected.
        assert_eq!(l.check(&[2; 32], t0), Ok(()));
        // After the lockout one more failure locks again.
        let later = t0 + LOCKOUT;
        assert_eq!(l.check(&pk, later), Ok(()));
        drop(l.begin_attempt(&pk, later));
        assert!(l.check(&pk, later).is_err());
    }

    #[test]
    fn an_attempt_in_progress_counts() {
        // The failure is counted before KE1 is processed: an attacker who
        // never sends KE3 still uses up attempts.
        let l = MemoryLimiter::default();
        let t0 = Instant::now();
        let pending: Vec<_> = (0..MAX_FAILURES)
            .map(|_| l.begin_attempt(&[3; 32], t0))
            .collect();
        assert!(l.check(&[3; 32], t0).is_err());
        drop(pending);
    }
}
