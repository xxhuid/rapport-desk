//! The server's second gate on remote logins (`docs/security.md` §2.4,
//! §4.4; `docs/stage2-ratelimit-design.md` §3).
//!
//! The agent is the only gate that can let anyone in; this one can only
//! refuse. It counts what the server sees for itself: a session the agent
//! accepted that ends without the agent's `SessionEstablished` is a failed
//! login. The counts live here, so restarting the agent or editing its
//! files does not reset them.
//!
//! - Per pair (controller device ID → target): 5 consecutive failures
//!   refuse that controller's new requests to that target for 15 minutes,
//!   doubling up to 24 hours. Keyed by the device ID the server verified at
//!   login, not by `controller_pk`, which the server cannot verify: anyone
//!   could fail in the owner's key's name and have the server lock the
//!   owner out (design §3.2).
//! - Per target: 30 failures a minute → for 10 minutes only controllers
//!   that completed a session with it in the last 24 hours get through.
//!
//! Memory only: an attacker cannot restart the server, and writing every
//! failure to the database would let strangers cause writes.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::config::Limits;

/// Entries kept at most per table; idle, unlocked ones go first.
const MAX_ENTRIES: usize = 65_536;
/// When a table is full, this many go at once, so a full table is scanned
/// once per that many failures, not on every one (review of PR #59, L1).
const EVICT_BATCH: usize = MAX_ENTRIES / 8;
/// A pair with no failure (and no lockout) for this long starts afresh.
const LEVEL_RESET: Duration = Duration::from_secs(24 * 3600);
const MINUTE: Duration = Duration::from_secs(60);
/// Lockout levels beyond this all mean the maximum.
const MAX_LEVEL: u32 = 16;

#[derive(Debug, Clone, Copy)]
struct Rules {
    fail_per_pair: u32,
    lock: Duration,
    lock_max: Duration,
    fail_per_target_per_min: usize,
    target_lock: Duration,
}

#[derive(Debug, Clone, Copy)]
struct Pair {
    failures: u32,
    /// Lockouts so far; the next lasts `lock * 2^level`.
    level: u32,
    locked_until: Option<Instant>,
    /// Last failure, or the end of the lockout it caused (may lie ahead):
    /// the quiet day before the level resets starts there.
    last: Instant,
}

#[derive(Debug, Default)]
struct Target {
    failures: VecDeque<Instant>,
    locked_until: Option<Instant>,
}

#[derive(Debug)]
pub struct AuthGate {
    rules: Rules,
    pairs: HashMap<(String, String), Pair>,
    targets: HashMap<String, Target>,
}

impl Rules {
    /// The lockout after `level` earlier ones: 15 min, 30 min ... 24 h.
    fn lock_for(&self, level: u32) -> Duration {
        self.lock
            .checked_mul(1u32 << level.min(MAX_LEVEL))
            .map_or(self.lock_max, |d| d.min(self.lock_max))
    }
}

impl Default for AuthGate {
    fn default() -> Self {
        Self::new(&Limits::default())
    }
}

fn retry(until: Instant, now: Instant) -> u32 {
    let left = until.saturating_duration_since(now);
    let s = left.as_secs() + u64::from(left.subsec_nanos() > 0);
    u32::try_from(s.max(1)).unwrap_or(u32::MAX)
}

impl AuthGate {
    pub fn new(l: &Limits) -> Self {
        Self {
            rules: Rules {
                fail_per_pair: l.auth_fail_per_pair,
                lock: Duration::from_secs(l.auth_lock_s),
                lock_max: Duration::from_secs(l.auth_lock_max_s),
                fail_per_target_per_min: l.auth_fail_per_target_per_min as usize,
                target_lock: Duration::from_secs(l.auth_target_lock_s),
            },
            pairs: HashMap::new(),
            targets: HashMap::new(),
        }
    }

    /// Whether `controller` may send a new request to `target`; checked
    /// before any database query. `Err(retry_after_s)` while locked.
    pub fn check_pair(&mut self, controller: &str, target: &str, now: Instant) -> Result<(), u32> {
        let key = (controller.to_owned(), target.to_owned());
        let Some(p) = self.pairs.get_mut(&key) else {
            return Ok(());
        };
        match p.locked_until {
            Some(u) if now < u => return Err(retry(u, now)),
            Some(u) => {
                // Over: the next failure locks again, for longer. The quiet
                // day before the level resets starts at the lockout's end.
                p.locked_until = None;
                p.failures = self.rules.fail_per_pair.saturating_sub(1);
                p.last = p.last.max(u);
            }
            None => {}
        }
        if now.saturating_duration_since(p.last) >= LEVEL_RESET {
            self.pairs.remove(&key);
        }
        Ok(())
    }

    /// Whether `target` takes requests from `controller`; `known`: it
    /// completed a session with the target in the last 24 hours.
    pub fn check_target(&mut self, target: &str, known: bool, now: Instant) -> Result<(), u32> {
        if known {
            return Ok(());
        }
        let Some(t) = self.targets.get_mut(target) else {
            return Ok(());
        };
        match t.locked_until {
            Some(u) if now < u => Err(retry(u, now)),
            Some(_) => {
                t.locked_until = None;
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// The agent reported a completed authentication: the pair's streak
    /// (and a lockout, if any is left) is cleared.
    pub fn succeeded(&mut self, controller: &str, target: &str) {
        self.pairs
            .remove(&(controller.to_owned(), target.to_owned()));
    }

    /// An accepted session ended without `SessionEstablished`. Returns what
    /// it locked, for the log.
    pub fn failed(&mut self, controller: &str, target: &str, now: Instant) -> Locked {
        let mut locked = Locked::default();
        if self.pairs.len() >= MAX_ENTRIES {
            self.prune(now);
        }
        let rules = self.rules;
        let p = self
            .pairs
            .entry((controller.to_owned(), target.to_owned()))
            .or_insert(Pair {
                failures: 0,
                level: 0,
                locked_until: None,
                last: now,
            });
        p.failures = p.failures.saturating_add(1);
        // Never earlier than a lockout's end already recorded: a failure
        // arriving during the lockout (a second, concurrent session) must
        // not pull the quiet day forward (re-review of PR #59, M1).
        p.last = p.last.max(now);
        if p.failures >= self.rules.fail_per_pair && p.locked_until.is_none() {
            let d = rules.lock_for(p.level);
            p.locked_until = Some(now + d);
            // The quiet day counts from the lockout's end, for `prune` too
            // (review of PR #59, M1): otherwise a day-long lockout would be
            // forgotten, level and all, the moment it ends.
            p.last = now + d;
            p.level = p.level.saturating_add(1).min(MAX_LEVEL);
            locked.pair = Some(d);
        }

        if self.targets.len() >= MAX_ENTRIES && !self.targets.contains_key(target) {
            self.prune(now);
        }
        {
            let t = self.targets.entry(target.to_owned()).or_default();
            while t
                .failures
                .front()
                .is_some_and(|f| now.saturating_duration_since(*f) >= MINUTE)
            {
                t.failures.pop_front();
            }
            t.failures.push_back(now);
            if t.failures.len() >= self.rules.fail_per_target_per_min
                && t.locked_until.is_none_or(|u| u <= now)
            {
                t.locked_until = Some(now + self.rules.target_lock);
                t.failures.clear();
                locked.target = Some(self.rules.target_lock);
            }
        }
        locked
    }

    /// Forgets idle state (called from the server's sweep).
    pub fn prune(&mut self, now: Instant) {
        self.pairs.retain(|_, p| {
            p.locked_until.is_some_and(|u| now < u)
                || now.saturating_duration_since(p.last) < LEVEL_RESET
        });
        self.targets.retain(|_, t| {
            while t
                .failures
                .front()
                .is_some_and(|f| now.saturating_duration_since(*f) >= MINUTE)
            {
                t.failures.pop_front();
            }
            t.locked_until.is_some_and(|u| now < u) || !t.failures.is_empty()
        });
        // Still full (a flood of fresh entries): drop a batch, unlocked
        // ones with the oldest activity first, then the locks that end
        // first.
        if self.pairs.len() >= MAX_ENTRIES {
            let mut keys: Vec<_> = self
                .pairs
                .iter()
                .map(|(k, p)| {
                    (
                        (p.locked_until.is_some(), p.locked_until, p.last),
                        k.clone(),
                    )
                })
                .collect();
            keys.select_nth_unstable_by_key(EVICT_BATCH, |(order, _)| *order);
            for (_, k) in keys.into_iter().take(EVICT_BATCH) {
                self.pairs.remove(&k);
            }
        }
        if self.targets.len() >= MAX_ENTRIES {
            let mut keys: Vec<_> = self
                .targets
                .iter()
                .map(|(k, t)| {
                    (
                        (
                            t.locked_until.is_some(),
                            t.locked_until,
                            t.failures.back().copied(),
                        ),
                        k.clone(),
                    )
                })
                .collect();
            keys.select_nth_unstable_by_key(EVICT_BATCH, |(order, _)| *order);
            for (_, k) in keys.into_iter().take(EVICT_BATCH) {
                self.targets.remove(&k);
            }
        }
    }
}

/// What one failure locked.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Locked {
    pub pair: Option<Duration>,
    pub target: Option<Duration>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: &str = "11111111111";
    const A: &str = "22222222222";

    fn gate() -> AuthGate {
        AuthGate::new(&Limits::default())
    }

    #[test]
    fn five_failures_lock_the_pair_and_double() {
        let mut g = gate();
        let mut t = Instant::now();
        for _ in 0..4 {
            assert_eq!(g.failed(C, A, t).pair, None);
            assert_eq!(g.check_pair(C, A, t), Ok(()));
        }
        assert_eq!(g.failed(C, A, t).pair, Some(Duration::from_secs(900)));
        assert_eq!(g.check_pair(C, A, t), Err(900));
        // Another controller, and the same controller elsewhere, are free.
        assert_eq!(g.check_pair("33333333333", A, t), Ok(()));
        assert_eq!(g.check_pair(C, "44444444444", t), Ok(()));
        let mut expected = 900;
        for _ in 0..10 {
            t += Duration::from_secs(expected);
            assert_eq!(g.check_pair(C, A, t), Ok(()));
            g.failed(C, A, t);
            expected = (expected * 2).min(86_400);
            assert_eq!(g.check_pair(C, A, t), Err(u32::try_from(expected).unwrap()));
        }
        assert_eq!(expected, 86_400);
    }

    #[test]
    fn a_success_clears_the_streak() {
        let mut g = gate();
        let t = Instant::now();
        for _ in 0..4 {
            g.failed(C, A, t);
        }
        g.succeeded(C, A);
        for _ in 0..4 {
            g.failed(C, A, t);
        }
        assert_eq!(g.check_pair(C, A, t), Ok(()));
    }

    #[test]
    fn a_quiet_day_after_the_lockout_resets_the_level() {
        let mut g = gate();
        let t0 = Instant::now();
        for _ in 0..5 {
            g.failed(C, A, t0);
        }
        let end = t0 + Duration::from_secs(900);
        assert_eq!(g.check_pair(C, A, end), Ok(()));
        let t1 = end + LEVEL_RESET;
        assert_eq!(g.check_pair(C, A, t1), Ok(()));
        for _ in 0..4 {
            g.failed(C, A, t1);
        }
        assert_eq!(g.check_pair(C, A, t1), Ok(()));
        g.failed(C, A, t1);
        assert_eq!(g.check_pair(C, A, t1), Err(900));
    }

    #[test]
    fn many_failures_on_a_target_admit_only_known_controllers() {
        let mut g = gate();
        let t = Instant::now();
        let mut locked = None;
        for i in 0..30 {
            let c = format!("{:011}", 50_000_000_000u64 + i);
            locked = g.failed(&c, A, t).target.or(locked);
        }
        assert_eq!(locked, Some(Duration::from_secs(600)));
        assert_eq!(g.check_target(A, false, t), Err(600));
        assert_eq!(g.check_target(A, true, t), Ok(()));
        assert_eq!(g.check_target("44444444444", false, t), Ok(()));
        assert_eq!(
            g.check_target(A, false, t + Duration::from_secs(600)),
            Ok(())
        );
    }

    #[test]
    fn the_target_window_slides() {
        let mut g = gate();
        let t = Instant::now();
        for i in 0..29 {
            g.failed(&format!("{:011}", 60_000_000_000u64 + i), A, t);
        }
        g.failed(C, A, t + MINUTE);
        assert_eq!(g.check_target(A, false, t + MINUTE), Ok(()));
    }

    #[test]
    fn the_sweep_keeps_the_level_until_a_quiet_day_after_the_lockout() {
        // Review of PR #59, M1: `prune` runs on every sweep; it must count
        // the quiet day from the lockout's end, not the last failure.
        let mut g = gate();
        let mut t = Instant::now();
        for _ in 0..5 {
            g.failed(C, A, t);
        }
        // Escalate to the day-long lockout, sweeping at each lockout's end.
        let mut expected = 900u64;
        while expected < 86_400 {
            t += Duration::from_secs(expected);
            g.prune(t);
            assert_eq!(g.check_pair(C, A, t), Ok(()));
            g.failed(C, A, t);
            expected = (expected * 2).min(86_400);
        }
        t += Duration::from_secs(86_400);
        g.prune(t);
        assert!(g.pairs.contains_key(&(C.to_owned(), A.to_owned())), "kept");
        assert_eq!(g.check_pair(C, A, t), Ok(()));
        g.failed(C, A, t);
        assert_eq!(g.check_pair(C, A, t), Err(86_400));
        // A quiet day after that lockout ends: forgotten.
        let quiet = t + Duration::from_secs(86_400) + LEVEL_RESET;
        g.prune(quiet);
        assert!(g.pairs.is_empty());
    }

    #[test]
    fn a_failure_during_the_lockout_does_not_shorten_the_quiet_day() {
        let mut g = gate();
        let mut t = Instant::now();
        for _ in 0..5 {
            g.failed(C, A, t);
        }
        let mut expected = 900u64;
        while expected < 86_400 {
            t += Duration::from_secs(expected);
            assert_eq!(g.check_pair(C, A, t), Ok(()));
            g.failed(C, A, t);
            expected = (expected * 2).min(86_400);
        }
        // A concurrent session ends 30 s into the day-long lockout.
        g.failed(C, A, t + Duration::from_secs(30));
        let end = t + Duration::from_secs(86_400);
        g.prune(end + Duration::from_secs(60));
        assert!(g.pairs.contains_key(&(C.to_owned(), A.to_owned())), "kept");
        let t2 = end + Duration::from_secs(60);
        assert_eq!(g.check_pair(C, A, t2), Ok(()));
        g.failed(C, A, t2);
        assert_eq!(g.check_pair(C, A, t2), Err(86_400));
    }

    #[test]
    fn a_full_table_is_trimmed_in_batches() {
        // Review of PR #59, L1.
        let mut g = gate();
        let t = Instant::now();
        let locked_pair = ("00000000000".to_owned(), A.to_owned());
        for _ in 0..5 {
            g.failed(&locked_pair.0, &locked_pair.1, t);
        }
        for i in 1..MAX_ENTRIES {
            g.failed(&format!("{i:011}"), &format!("{:011}", i % 1000), t);
        }
        assert_eq!(g.pairs.len(), MAX_ENTRIES);
        g.failed("99999999999", A, t);
        assert!(
            g.pairs.len() <= MAX_ENTRIES - EVICT_BATCH + 1,
            "{}",
            g.pairs.len()
        );
        // Unlocked entries go before locked ones.
        assert!(g.pairs.contains_key(&locked_pair));
        assert_eq!(g.check_pair(&locked_pair.0, A, t), Err(900));
    }

    #[test]
    fn prune_forgets_idle_pairs_but_keeps_locks() {
        let mut g = gate();
        let t = Instant::now();
        g.failed(C, A, t);
        for _ in 0..5 {
            g.failed("33333333333", A, t);
        }
        let later = t + LEVEL_RESET;
        g.prune(later);
        // The unlocked pair is idle a day after its failure; the locked one
        // only a day after its lockout ends.
        assert!(!g.pairs.contains_key(&(C.to_owned(), A.to_owned())));
        assert_eq!(g.pairs.len(), 1);
        g.prune(later + Duration::from_secs(900));
        assert!(g.pairs.is_empty());
        assert!(g.targets.is_empty());
    }
}
