//! Recovery from a broken connection (`docs/stage2-ice-recovery-design.md`
//! §5): the limits both sides apply while the controller restarts ICE.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Controller: a session that has not recovered this long after the
/// interruption ends (design §5.2 step 7; protocol §9.1).
pub const RECOVERY_LIMIT: Duration = Duration::from_secs(30);
/// Agent: the same, longer because the two sides may notice the break some
/// seconds apart and only the controller can restart ICE (design §12.3).
pub const AGENT_RECOVERY_LIMIT: Duration = Duration::from_secs(40);
/// Controller: an ICE restart not answered within this time is sent again.
pub const ANSWER_WAIT: Duration = Duration::from_secs(4);
/// Controller: an answered one gets this long to connect.
pub const CONNECT_WAIT: Duration = Duration::from_secs(8);
/// Controller: no two restarts are closer than this, whatever the agent
/// answers.
pub const MIN_ATTEMPT_INTERVAL: Duration = Duration::from_secs(1);
/// Both: once ICE connected again after a restart, `control` may stay
/// blocked this long, until SCTP retransmits what was lost (design §12.12).
pub const CONTROL_GRACE: Duration = Duration::from_secs(16);
/// Controller: refresh TURN credentials first when they expire sooner.
pub const TURN_REFRESH_MARGIN: Duration = Duration::from_secs(60);
/// Controller: how long to wait for refreshed credentials.
pub const TURN_REFRESH_WAIT: Duration = Duration::from_secs(2);
/// Agent: restart offers accepted per session per minute (design §5.3).
pub const AGENT_RESTARTS_PER_MINUTE: usize = 12;

/// The controller's restart attempts in one recovery.
#[derive(Debug)]
pub struct Attempts {
    started: Instant,
    made: u32,
    last: Option<Instant>,
    /// When the next one is due.
    next: Instant,
}

impl Attempts {
    pub fn new(started: Instant) -> Self {
        Self {
            started,
            made: 0,
            last: None,
            next: started,
        }
    }

    /// True when the next restart should be sent now: the first at once,
    /// the next [`ANSWER_WAIT`] later or [`CONNECT_WAIT`] after the answer,
    /// until [`RECOVERY_LIMIT`] (design §12.3).
    pub fn due(&mut self, now: Instant) -> bool {
        if self.expired(now) || now < self.next {
            return false;
        }
        self.made += 1;
        self.last = Some(now);
        self.next = now + ANSWER_WAIT;
        true
    }

    /// The answer to the last attempt was applied.
    pub fn answered(&mut self, now: Instant) {
        self.next = now + CONNECT_WAIT;
    }

    /// The last attempt cannot succeed (its answer came too late to be
    /// applied): the next one is due at once, but never within
    /// [`MIN_ATTEMPT_INTERVAL`] of the last.
    pub fn retry_now(&mut self, now: Instant) {
        self.next = self.last.map_or(now, |t| t + MIN_ATTEMPT_INTERVAL);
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

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    #[test]
    fn unanswered_attempts_repeat_every_four_seconds_for_thirty() {
        let t0 = Instant::now();
        let mut a = Attempts::new(t0);
        let made: Vec<u64> = (0..60).filter(|s| a.due(t0 + secs(*s))).collect();
        assert_eq!(made, [0, 4, 8, 12, 16, 20, 24, 28]);
        assert_eq!(a.made(), 8);
        // The agent accepts them all.
        assert!(made.len() <= AGENT_RESTARTS_PER_MINUTE);
        assert!(!a.expired(t0 + secs(29)));
        assert!(a.expired(t0 + RECOVERY_LIMIT));
    }

    #[test]
    fn an_answered_attempt_gets_eight_seconds_to_connect() {
        let t0 = Instant::now();
        let mut a = Attempts::new(t0);
        assert!(a.due(t0));
        a.answered(t0 + secs(1));
        assert!(!a.due(t0 + secs(8)));
        assert!(a.due(t0 + secs(9)));
        // The next one is unanswered again.
        assert!(!a.due(t0 + secs(12)));
        assert!(a.due(t0 + secs(13)));
    }

    #[test]
    fn answers_that_cannot_be_applied_do_not_cause_a_flood() {
        let t0 = Instant::now();
        let mut a = Attempts::new(t0);
        assert!(a.due(t0));
        a.retry_now(t0 + secs(3));
        assert!(a.due(t0 + secs(3)));
        for ms in [0, 10, 500, 999] {
            let t = t0 + secs(3) + Duration::from_millis(ms);
            a.retry_now(t);
            assert!(!a.due(t), "{ms}");
        }
        assert!(a.due(t0 + secs(4)));
    }

    #[test]
    fn no_attempt_after_the_limit() {
        let t0 = Instant::now();
        let mut a = Attempts::new(t0);
        assert!(!a.due(t0 + RECOVERY_LIMIT));
        assert_eq!(a.made(), 0);
    }

    #[test]
    fn the_agent_accepts_twelve_restarts_a_minute() {
        let t0 = Instant::now();
        let mut g = RestartGate::default();
        for i in 0..12 {
            assert!(g.allow(t0 + secs(i)), "{i}");
        }
        assert!(!g.allow(t0 + secs(12)));
        assert!(!g.allow(t0 + secs(59)));
        // The first one ages out.
        assert!(g.allow(t0 + secs(60)));
        assert!(!g.allow(t0 + secs(60)));
    }
}
