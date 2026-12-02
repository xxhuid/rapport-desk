//! Session state machine, heartbeats and reconnection (`docs/protocol.md` §8.2, §9).
#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

/// Session heartbeat interval (`docs/protocol.md` §8.2).
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
/// No control message for this long means the session path is broken.
pub const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(3);

/// Tracks liveness of the peer on the `control` channel.
///
/// Time is passed in explicitly so the logic is testable without sleeping.
#[derive(Debug)]
pub struct HeartbeatMonitor {
    last_seen: Instant,
    timeout: Duration,
}

impl HeartbeatMonitor {
    pub fn new(now: Instant) -> Self {
        Self {
            last_seen: now,
            timeout: HEARTBEAT_TIMEOUT,
        }
    }

    /// Call on every message received on the `control` channel.
    pub fn on_message(&mut self, now: Instant) {
        if now > self.last_seen {
            self.last_seen = now;
        }
    }

    pub fn is_alive(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_seen) < self.timeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alive_until_timeout() {
        let t0 = Instant::now();
        let mut m = HeartbeatMonitor::new(t0);
        assert!(m.is_alive(t0 + Duration::from_millis(2999)));
        assert!(!m.is_alive(t0 + HEARTBEAT_TIMEOUT));
        m.on_message(t0 + Duration::from_secs(2));
        assert!(m.is_alive(t0 + Duration::from_millis(4999)));
        assert!(!m.is_alive(t0 + Duration::from_secs(5)));
    }

    #[test]
    fn older_timestamps_do_not_rewind() {
        let t0 = Instant::now();
        let mut m = HeartbeatMonitor::new(t0 + Duration::from_secs(2));
        m.on_message(t0);
        assert!(m.is_alive(t0 + Duration::from_millis(4999)));
    }
}
