//! Whether the path to the other side still works
//! (`docs/stage2-ice-recovery-design.md` §13.3).
//!
//! `control` is reliable and ordered: when a message is lost twice, the
//! channel stands still for seconds although the network is fine. So its
//! silence alone is no sign of a break; the bytes that arrive on the path
//! and the answers to ICE connectivity checks are looked at too.

use crate::recovery::{CONTROL_STALL_LIMIT, MAX_EMPTY_RECOVERIES};
use crate::{DATA_TIMEOUT, PONG_TIMEOUT};
use std::fmt;
use std::time::{Duration, Instant};

/// Why a session was interrupted, for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// Nothing at all arrived for [`DATA_TIMEOUT`].
    NoData,
    /// Controller: the agent is heard but does not hear us.
    NoPong,
    /// Something arrives, but no message for [`CONTROL_STALL_LIMIT`].
    ControlStalled,
    IceFailed,
    /// Agent: the controller restarted ICE first.
    PeerRestart,
}

impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoData => "no data",
            Self::NoPong => "no pong",
            Self::ControlStalled => "control stalled",
            Self::IceFailed => "ICE failed",
            Self::PeerRestart => "peer restarted ICE",
        })
    }
}

/// How long each sign of life has been missing, for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Silence {
    pub data: Duration,
    pub control: Duration,
    pub pong: Duration,
    pub checks: Duration,
}

impl fmt::Display for Silence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "silent for: data {:.1} s, control {:.1} s, pong {:.1} s, checks {:.1} s",
            self.data.as_secs_f64(),
            self.control.as_secs_f64(),
            self.pong.as_secs_f64(),
            self.checks.as_secs_f64()
        )
    }
}

/// When each sign of life was last seen.
#[derive(Debug)]
pub(crate) struct Watch {
    data: Instant,
    control: Instant,
    pong: Instant,
    checks: Instant,
    /// The transport's counters when last looked at: bytes, check answers.
    counters: Option<(u64, u64)>,
    /// ICE recovered, and nothing was heard from the other side since; not
    /// yet counted in `empty`.
    unanswered: bool,
    /// Recoveries in a row after which it was not heard.
    empty: u32,
}

impl Watch {
    pub fn new(now: Instant) -> Self {
        Self {
            data: now,
            control: now,
            pong: now,
            checks: now,
            counters: None,
            unanswered: false,
            empty: 0,
        }
    }

    pub fn on_control(&mut self, now: Instant) {
        self.control = self.control.max(now);
        self.data = self.data.max(now);
    }

    pub fn on_pong(&mut self, now: Instant) {
        self.pong = self.pong.max(now);
    }

    /// The other side was understood: the path carries messages.
    pub fn heard(&mut self) {
        self.unanswered = false;
        self.empty = 0;
    }

    /// The counters of the path in use. Any change counts: they start anew
    /// on another path. True if something arrived since the last call.
    pub fn on_traffic(&mut self, now: Instant, bytes: u64, checks: u64) -> bool {
        let Some((b, c)) = self.counters.replace((bytes, checks)) else {
            return false;
        };
        if c != checks {
            self.checks = self.checks.max(now);
        }
        if b != bytes {
            self.data = self.data.max(now);
        }
        b != bytes
    }

    /// ICE connected after a restart: everything counts from now on.
    pub fn reconnected(&mut self, now: Instant) {
        (self.data, self.control, self.pong, self.checks) = (now, now, now, now);
        self.unanswered = true;
    }

    /// The agent's rule.
    pub fn agent_break(&self, now: Instant) -> Option<Cause> {
        let s = self.silence(now);
        if s.data >= DATA_TIMEOUT {
            Some(Cause::NoData)
        } else if s.control >= CONTROL_STALL_LIMIT {
            Some(Cause::ControlStalled)
        } else {
            None
        }
    }

    /// The controller's rule. It alone can tell that the other direction
    /// is broken, and only it restarts ICE.
    pub fn controller_break(&self, now: Instant) -> Option<Cause> {
        let s = self.silence(now);
        if s.data >= DATA_TIMEOUT {
            Some(Cause::NoData)
        } else if s.pong >= PONG_TIMEOUT && s.checks >= PONG_TIMEOUT {
            Some(Cause::NoPong)
        } else if s.pong >= CONTROL_STALL_LIMIT {
            Some(Cause::ControlStalled)
        } else {
            None
        }
    }

    /// The session is interrupted. True: give up, as the last
    /// [`MAX_EMPTY_RECOVERIES`] recoveries brought no message (design
    /// §13.4). Each recovery through ICE counts once, however often the path
    /// breaks after it. A restart by the controller does not count: it may
    /// need several until one connects on both sides.
    pub fn interrupted(&mut self, cause: Cause) -> bool {
        if cause != Cause::PeerRestart && std::mem::take(&mut self.unanswered) {
            self.empty += 1;
        }
        self.empty >= MAX_EMPTY_RECOVERIES
    }

    pub fn silence(&self, now: Instant) -> Silence {
        let since = |t: Instant| now.saturating_duration_since(t);
        Silence {
            data: since(self.data),
            control: since(self.control),
            pong: since(self.pong),
            checks: since(self.checks),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    /// Feeds counters every second until one side reports a break.
    fn first_break(
        agent: bool,
        mut each: impl FnMut(u64, Instant, &mut Watch),
    ) -> Option<(u64, Cause)> {
        let t0 = Instant::now();
        let mut w = Watch::new(t0);
        w.on_traffic(t0, 0, 0);
        (1..=30).find_map(|s| {
            let now = t0 + S * u32::try_from(s).unwrap_or(0);
            each(s, now, &mut w);
            let c = if agent {
                w.agent_break(now)
            } else {
                w.controller_break(now)
            };
            c.map(|c| (s, c))
        })
    }

    #[test]
    fn a_dead_path_is_noticed_after_three_seconds() {
        for agent in [true, false] {
            assert_eq!(first_break(agent, |_, _, _| {}), Some((3, Cause::NoData)));
        }
    }

    #[test]
    fn a_blocked_channel_on_a_live_path_is_no_break_for_sixteen_seconds() {
        for agent in [true, false] {
            let r = first_break(agent, |s, now, w| {
                w.on_traffic(now, s * 100, s);
            });
            assert_eq!(r, Some((16, Cause::ControlStalled)));
        }
    }

    #[test]
    fn the_controller_notices_that_it_is_not_heard() {
        // The agent's messages arrive; nothing of ours is answered.
        let r = first_break(false, |s, now, w| {
            w.on_traffic(now, s * 100, 0);
            w.on_control(now);
        });
        assert_eq!(r, Some((6, Cause::NoPong)));
        // Answered checks show that both directions work.
        let r = first_break(false, |s, now, w| {
            w.on_traffic(now, s * 100, s / 2);
            w.on_control(now);
        });
        assert_eq!(r, Some((16, Cause::ControlStalled)));
        // So do pongs when the checks happen to get lost.
        let r = first_break(false, |s, now, w| {
            w.on_traffic(now, s * 100, 0);
            w.on_pong(now);
        });
        assert_eq!(r, None);
    }

    #[test]
    fn counters_that_start_anew_are_a_sign_of_life() {
        let t0 = Instant::now();
        let mut w = Watch::new(t0);
        assert!(!w.on_traffic(t0, 5000, 7), "nothing to compare with");
        assert!(!w.on_traffic(t0 + S, 5000, 7));
        assert!(w.on_traffic(t0 + S * 2, 40, 1));
        assert_eq!(w.agent_break(t0 + S * 4), None);
        assert_eq!(w.agent_break(t0 + S * 5), Some(Cause::NoData));
    }

    #[test]
    fn three_recoveries_without_a_message_are_the_end() {
        let now = Instant::now();
        let mut w = Watch::new(now);
        assert!(!w.interrupted(Cause::NoData));
        for _ in 0..2 {
            w.reconnected(now);
            assert!(!w.interrupted(Cause::ControlStalled));
        }
        // A message in between starts the count anew.
        w.reconnected(now);
        w.heard();
        assert!(!w.interrupted(Cause::NoData));
        for _ in 0..2 {
            w.reconnected(now);
            assert!(!w.interrupted(Cause::IceFailed));
        }
        // One recovery counts once, however often the path breaks after it.
        assert!(!w.interrupted(Cause::NoData));
        assert!(!w.interrupted(Cause::NoData));
        // The controller's further attempts do not count.
        w.reconnected(now);
        assert!(!w.interrupted(Cause::PeerRestart));
        w.reconnected(now);
        assert!(w.interrupted(Cause::NoData));
    }
}
