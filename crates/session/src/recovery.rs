//! Recovery from a broken connection (`docs/stage2-ice-recovery-design.md`
//! §5): the limits both sides apply while the controller restarts ICE.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// A session that has not recovered this long after the interruption ends
/// (design §5.2 step 7, §5.3 step 5; protocol §9.1).
pub const RECOVERY_LIMIT: Duration = Duration::from_secs(30);
/// Controller: one ICE restart attempt lasts this long before the next.
pub const ATTEMPT_INTERVAL: Duration = Duration::from_secs(8);
/// Controller: restart attempts within [`RECOVERY_LIMIT`].
pub const MAX_ATTEMPTS: u32 = 3;
/// Controller: refresh TURN credentials first when they expire sooner.
pub const TURN_REFRESH_MARGIN: Duration = Duration::from_secs(60);
/// Controller: how long to wait for refreshed credentials.
pub const TURN_REFRESH_WAIT: Duration = Duration::from_secs(2);
/// Agent: restart offers accepted per session per minute (design §5.3).
pub const AGENT_RESTARTS_PER_MINUTE: usize = 6;

/// The controller's restart attempts in one recovery.
#[derive(Debug)]
pub struct Attempts {
    started: Instant,
    made: u32,
    last: Option<Instant>,
}

impl Attempts {
    pub fn new(started: Instant) -> Self {
        Self {
            started,
            made: 0,
            last: None,
        }
    }

    /// True when the next restart should be sent now: the first at once,
    /// then every [`ATTEMPT_INTERVAL`], at most [`MAX_ATTEMPTS`], never
    /// after [`RECOVERY_LIMIT`].
    pub fn due(&mut self, now: Instant) -> bool {
        if self.made >= MAX_ATTEMPTS || self.expired(now) {
            return false;
        }
        if self
            .last
            .is_some_and(|t| now.saturating_duration_since(t) < ATTEMPT_INTERVAL)
        {
            return false;
        }
        self.made += 1;
        self.last = Some(now);
        true
    }

    /// The last attempt cannot succeed (its answer came too late to be
    /// applied): the next one, if any is left, is due at once.
    pub fn retry_now(&mut self) {
        self.last = None;
    }

    pub fn made(&self) -> u32 {
        self.made
    }

    pub fn expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.started) >= RECOVERY_LIMIT
    }

    pub fn elapsed(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.started)
    }
}

/// The agent's limit on restart offers: [`AGENT_RESTARTS_PER_MINUTE`] in
/// any 60 seconds; more are dropped.
#[derive(Debug, Default)]
pub struct RestartGate {
    accepted: VecDeque<Instant>,
}

impl RestartGate {
    pub fn allow(&mut self, now: Instant) -> bool {
        while self
            .accepted
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= Duration::from_secs(60))
        {
            self.accepted.pop_front();
        }
        if self.accepted.len() >= AGENT_RESTARTS_PER_MINUTE {
            return false;
        }
        self.accepted.push_back(now);
        true
    }
}

/// Where a session stands (shared by both sides).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Liveness {
    Active,
    /// Since this instant.
    Recovering(Instant),
    Lost,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_attempts_eight_seconds_apart_within_thirty() {
        let t0 = Instant::now();
        let mut a = Attempts::new(t0);
        assert!(a.due(t0));
        assert!(!a.due(t0 + Duration::from_secs(7)));
        assert!(a.due(t0 + Duration::from_secs(8)));
        assert!(a.due(t0 + Duration::from_secs(16)));
        assert_eq!(a.made(), 3);
        assert!(!a.due(t0 + Duration::from_secs(24)));
        assert!(!a.expired(t0 + Duration::from_secs(29)));
        assert!(a.expired(t0 + RECOVERY_LIMIT));
    }

    #[test]
    fn no_attempt_after_the_limit() {
        let t0 = Instant::now();
        let mut a = Attempts::new(t0);
        assert!(!a.due(t0 + RECOVERY_LIMIT));
        assert_eq!(a.made(), 0);
    }

    #[test]
    fn the_agent_accepts_six_restarts_a_minute() {
        let t0 = Instant::now();
        let mut g = RestartGate::default();
        for i in 0..6 {
            assert!(g.allow(t0 + Duration::from_secs(i)), "{i}");
        }
        assert!(!g.allow(t0 + Duration::from_secs(10)));
        assert!(!g.allow(t0 + Duration::from_secs(59)));
        // The first one ages out.
        assert!(g.allow(t0 + Duration::from_secs(60)));
        assert!(!g.allow(t0 + Duration::from_secs(60)));
    }
}
