//! Interfaces the session manager leaves to later tasks
//! (`docs/stage2-agent-design.md` §6.4), with the stage 2 defaults.
//!
//! | Interface      | Default here                                   | Real one |
//! |----------------|------------------------------------------------|----------|
//! | [`AccessPolicy`] | allow everyone                                 | 2.7      |
//! | [`AuthLimiter`]  | in memory: 5 failures per controller key lock it for 15 minutes; 30 failures a minute on the device pause every password login for 10 minutes | 2.8 |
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
    /// `Err(retry_after_s)` while the controller (or every password login)
    /// is locked out.
    fn check(&self, controller_pk: &Pk, now: Instant) -> Result<(), u32>;
    /// Checks again and counts a failure *now*; returns the attempt that
    /// withdraws it on success (`establish::Attempt`). Dropping the attempt
    /// keeps it. `Err(retry_after_s)` when locked: do not process KE1 then
    /// (security review M1: sessions accepted before the lockout must not
    /// get their guess).
    fn begin_attempt(&self, controller_pk: &Pk, now: Instant) -> Result<Box<dyn Attempt>, u32>;
}

/// Consecutive failures before a controller key is locked out.
pub const MAX_FAILURES: u32 = 5;
pub const LOCKOUT: Duration = Duration::from_secs(15 * 60);
/// Failures per minute on this device, whatever the key, before every
/// password login is refused (protocol §6.7 "global"; review H1: the
/// controller chooses its key, so a per-key limit alone stops nobody).
pub const GLOBAL_MAX_FAILURES: usize = 30;
pub const GLOBAL_WINDOW: Duration = Duration::from_secs(60);
pub const GLOBAL_LOCKOUT: Duration = Duration::from_secs(10 * 60);
/// Keys remembered at most; the oldest unlocked entries go first.
const MAX_ENTRIES: usize = 4096;

#[derive(Debug, Default)]
struct Entry {
    failures: u32,
    locked_until: Option<Instant>,
    /// The attempt whose failure count caused the lockout.
    locked_by: Option<u64>,
}

#[derive(Debug, Default)]
struct State {
    keys: HashMap<Pk, Entry>,
    /// Attempts in progress or failed within [`GLOBAL_WINDOW`], by id; a
    /// success removes its own.
    recent: Vec<(u64, Instant)>,
    next_id: u64,
    global_until: Option<Instant>,
}

impl State {
    fn locked(&mut self, pk: &Pk, now: Instant) -> Result<(), u32> {
        if let Some(until) = self.global_until {
            if now < until {
                return Err(retry(until, now));
            }
            self.global_until = None;
        }
        let Some(e) = self.keys.get_mut(pk) else {
            return Ok(());
        };
        match e.locked_until {
            Some(until) if now < until => Err(retry(until, now)),
            Some(_) => {
                // The lockout is over; the next failure locks again at once.
                e.locked_until = None;
                e.locked_by = None;
                e.failures = MAX_FAILURES - 1;
                Ok(())
            }
            None => Ok(()),
        }
    }

    fn prune(&mut self, now: Instant) {
        self.recent
            .retain(|(_, t)| now.saturating_duration_since(*t) < GLOBAL_WINDOW);
        if self.keys.len() >= MAX_ENTRIES {
            self.keys
                .retain(|_, e| e.locked_until.is_some_and(|u| now < u));
        }
    }
}

fn retry(until: Instant, now: Instant) -> u32 {
    let left = until.saturating_duration_since(now).as_secs();
    u32::try_from(left.max(1)).unwrap_or(u32::MAX)
}

/// The stage 2 limiter, in memory (a restart forgets it; task 2.8 persists
/// it, doubles lockouts and adds the remaining dimensions).
#[derive(Debug, Default, Clone)]
pub struct MemoryLimiter {
    inner: Arc<Mutex<State>>,
}

impl MemoryLimiter {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl AuthLimiter for MemoryLimiter {
    fn check(&self, controller_pk: &Pk, now: Instant) -> Result<(), u32> {
        self.lock().locked(controller_pk, now)
    }

    fn begin_attempt(&self, controller_pk: &Pk, now: Instant) -> Result<Box<dyn Attempt>, u32> {
        let mut st = self.lock();
        st.locked(controller_pk, now)?;
        st.prune(now);
        let id = st.next_id;
        st.next_id += 1;
        st.recent.push((id, now));
        if st.recent.len() >= GLOBAL_MAX_FAILURES {
            tracing::warn!("too many failed logins on this device; password logins paused");
            st.global_until = Some(now + GLOBAL_LOCKOUT);
        }
        let e = st.keys.entry(*controller_pk).or_default();
        e.failures = e.failures.saturating_add(1);
        if e.failures >= MAX_FAILURES {
            e.locked_until = Some(now + LOCKOUT);
            e.locked_by = Some(id);
        }
        Ok(Box::new(MemoryAttempt {
            limiter: self.clone(),
            controller_pk: *controller_pk,
            id,
        }))
    }
}

struct MemoryAttempt {
    limiter: MemoryLimiter,
    controller_pk: Pk,
    id: u64,
}

impl Attempt for MemoryAttempt {
    fn succeed(self: Box<Self>) {
        let mut st = self.limiter.lock();
        st.recent.retain(|(id, _)| *id != self.id);
        // A success clears the streak ("consecutive failures"), and the
        // lockout only if this very attempt caused it (it was counted as a
        // failure in advance); not one that other attempts caused meanwhile
        // (review L6).
        if let Some(e) = st.keys.get_mut(&self.controller_pk)
            && (e.locked_until.is_none() || e.locked_by == Some(self.id))
        {
            *e = Entry::default();
        }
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

    fn fail(l: &MemoryLimiter, pk: &Pk, now: Instant) {
        drop(l.begin_attempt(pk, now).unwrap());
    }

    #[test]
    fn five_failures_lock_and_success_clears() {
        let l = MemoryLimiter::default();
        let t0 = Instant::now();
        let pk = [1; 32];
        for _ in 0..MAX_FAILURES - 1 {
            assert_eq!(l.check(&pk, t0), Ok(()));
            fail(&l, &pk, t0);
        }
        assert_eq!(l.check(&pk, t0), Ok(()));
        // A success in between resets the streak.
        l.begin_attempt(&pk, t0).unwrap().succeed();
        for _ in 0..MAX_FAILURES {
            fail(&l, &pk, t0);
        }
        let left = l.check(&pk, t0).unwrap_err();
        assert!(left > 14 * 60 && left <= 15 * 60, "{left}");
        // Other controllers are not affected.
        assert_eq!(l.check(&[2; 32], t0), Ok(()));
        // After the lockout one more failure locks again.
        let later = t0 + LOCKOUT;
        assert_eq!(l.check(&pk, later), Ok(()));
        fail(&l, &pk, later);
        assert!(l.check(&pk, later).is_err());
    }

    #[test]
    fn an_attempt_in_progress_counts() {
        // The failure is counted before KE1 is processed: an attacker who
        // never sends KE3 still uses up attempts.
        let l = MemoryLimiter::default();
        let t0 = Instant::now();
        let pending: Vec<_> = (0..MAX_FAILURES)
            .map(|_| l.begin_attempt(&[3; 32], t0).unwrap())
            .collect();
        assert!(l.check(&[3; 32], t0).is_err());
        drop(pending);
    }

    #[test]
    fn locked_keys_get_no_more_attempts() {
        // Review M1: sessions accepted before the lockout are refused at
        // KE1, so parallel sessions do not multiply the guesses.
        let l = MemoryLimiter::default();
        let t0 = Instant::now();
        let pk = [4; 32];
        for _ in 0..MAX_FAILURES {
            fail(&l, &pk, t0);
        }
        assert!(l.begin_attempt(&pk, t0).is_err());
    }

    #[test]
    fn a_success_does_not_lift_a_lockout() {
        // Review L6: an attempt that started before the lockout succeeds.
        let l = MemoryLimiter::default();
        let t0 = Instant::now();
        let pk = [5; 32];
        let early = l.begin_attempt(&pk, t0).unwrap();
        for _ in 0..MAX_FAILURES - 1 {
            fail(&l, &pk, t0);
        }
        assert!(l.check(&pk, t0).is_err());
        early.succeed();
        assert!(l.check(&pk, t0).is_err());
    }

    #[test]
    fn the_attempt_that_would_lock_may_still_succeed() {
        // Four failures, then the right password: counted as the fifth in
        // advance, but the success lifts the lockout it caused.
        let l = MemoryLimiter::default();
        let t0 = Instant::now();
        let pk = [6; 32];
        for _ in 0..MAX_FAILURES - 1 {
            fail(&l, &pk, t0);
        }
        let last = l.begin_attempt(&pk, t0).unwrap();
        assert!(l.check(&pk, t0).is_err());
        last.succeed();
        assert_eq!(l.check(&pk, t0), Ok(()));
    }

    #[test]
    fn fresh_keys_hit_the_global_limit() {
        // Review H1: a new key per attempt.
        let l = MemoryLimiter::default();
        let t0 = Instant::now();
        for i in 0..GLOBAL_MAX_FAILURES {
            let mut pk = [0; 32];
            pk[..8].copy_from_slice(&(i as u64).to_be_bytes());
            fail(&l, &pk, t0);
        }
        let left = l.check(&[0xEE; 32], t0).unwrap_err();
        assert!(left > 9 * 60, "{left}");
        assert!(l.begin_attempt(&[0xEF; 32], t0).is_err());
        // Over after the global lockout.
        assert_eq!(l.check(&[0xEE; 32], t0 + GLOBAL_LOCKOUT), Ok(()));
    }

    #[test]
    fn the_global_window_slides() {
        let l = MemoryLimiter::default();
        let t0 = Instant::now();
        for i in 0..GLOBAL_MAX_FAILURES - 1 {
            fail(&l, &[i as u8; 32], t0);
        }
        // A minute later the old failures no longer count.
        let t1 = t0 + GLOBAL_WINDOW;
        fail(&l, &[0xAA; 32], t1);
        assert_eq!(l.check(&[0xAB; 32], t1), Ok(()));
        // Successful logins do not count either.
        for _ in 0..GLOBAL_MAX_FAILURES {
            l.begin_attempt(&[0xAC; 32], t1).unwrap().succeed();
        }
        assert_eq!(l.check(&[0xAB; 32], t1), Ok(()));
    }
}
