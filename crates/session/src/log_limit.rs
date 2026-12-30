//! Keeps a repeated warning from filling the log
//! (`docs/stage2-ice-recovery-design.md` §12.7).

use std::fmt;
use std::time::{Duration, Instant};

/// The same line is written at most this often.
pub const REPEAT_INTERVAL: Duration = Duration::from_secs(60);
/// Different lines told apart; the text of some comes from the network.
const MAX_LINES: usize = 8;

/// Lets a line through at once the first time, then once a minute with the
/// number left out in between.
#[derive(Debug, Default)]
pub struct LogLimit {
    lines: Vec<Line>,
}

#[derive(Debug)]
struct Line {
    text: String,
    written: Instant,
    left_out: u64,
}

/// How often a line was left out; prints nothing for 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeftOut(pub u64);

impl fmt::Display for LeftOut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            0 => Ok(()),
            n => write!(f, " ({n} more since the last such line)"),
        }
    }
}

impl LogLimit {
    /// Whether to write `text` now, and how many were left out before it.
    pub fn check(&mut self, now: Instant, text: &str) -> Option<LeftOut> {
        let due = |l: &Line| now.saturating_duration_since(l.written) >= REPEAT_INTERVAL;
        if let Some(l) = self.lines.iter_mut().find(|l| l.text == text) {
            if !due(l) {
                l.left_out += 1;
                return None;
            }
            l.written = now;
            return Some(LeftOut(std::mem::take(&mut l.left_out)));
        }
        let new = Line {
            text: text.to_owned(),
            written: now,
            left_out: 0,
        };
        if self.lines.len() < MAX_LINES {
            self.lines.push(new);
            return Some(LeftOut(0));
        }
        // Full: replace one that could be written again anyway. Without
        // one, too many different lines come at once: this one is not
        // written, only counted with the oldest.
        let oldest = self.lines.iter_mut().min_by_key(|l| l.written)?;
        if !due(oldest) {
            oldest.left_out += 1;
            return None;
        }
        let left_out = oldest.left_out;
        *oldest = new;
        Some(LeftOut(left_out))
    }

    /// What is left out by now, as if the last of each were written: for a
    /// log that is counted, once no more are expected.
    pub fn flush(&mut self) -> Vec<(String, LeftOut)> {
        self.lines
            .iter_mut()
            .filter(|l| l.left_out > 0)
            .map(|l| {
                let more = std::mem::take(&mut l.left_out) - 1;
                (l.text.clone(), LeftOut(more))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    #[test]
    fn the_first_is_written_at_once_then_one_a_minute_with_the_count() {
        let mut l = LogLimit::default();
        let t0 = Instant::now();
        assert_eq!(l.check(t0, "a"), Some(LeftOut(0)));
        for s in 1..60 {
            assert_eq!(l.check(t0 + S * s, "a"), None);
        }
        assert_eq!(l.check(t0 + S * 60, "a"), Some(LeftOut(59)));
        assert_eq!(l.check(t0 + S * 61, "a"), None);
        // Rare ones are all written.
        assert_eq!(l.check(t0 + S * 200, "a"), Some(LeftOut(1)));
        assert_eq!(l.check(t0 + S * 300, "a"), Some(LeftOut(0)));
    }

    #[test]
    fn different_lines_do_not_hold_each_other_back() {
        let mut l = LogLimit::default();
        let t0 = Instant::now();
        assert_eq!(l.check(t0, "a"), Some(LeftOut(0)));
        assert_eq!(l.check(t0, "b"), Some(LeftOut(0)));
        assert_eq!(l.check(t0 + S, "a"), None);
        assert_eq!(l.check(t0 + S, "b"), None);
    }

    #[test]
    fn ever_new_lines_are_limited_too() {
        let mut l = LogLimit::default();
        let t0 = Instant::now();
        let written = (0..1000)
            .filter(|i| l.check(t0 + S * (i / 100), &i.to_string()).is_some())
            .count();
        assert_eq!(written, MAX_LINES);
        assert_eq!(l.lines.len(), MAX_LINES);
        // A minute later there is room again, and the count is not lost.
        assert_eq!(l.check(t0 + S * 60, "new"), Some(LeftOut(992)));
    }

    #[test]
    fn a_flush_accounts_for_every_line_left_out() {
        let mut l = LogLimit::default();
        let t0 = Instant::now();
        l.check(t0, "once");
        for s in 0..4 {
            l.check(t0 + S * s, "often");
        }
        l.check(t0, "twice");
        l.check(t0 + S, "twice");
        assert_eq!(
            l.flush(),
            [
                ("often".to_owned(), LeftOut(2)),
                ("twice".to_owned(), LeftOut(0))
            ]
        );
        assert!(l.flush().is_empty());
    }

    #[test]
    fn the_count_is_only_shown_when_there_is_one() {
        assert_eq!(format!("x{}", LeftOut(0)), "x");
        assert_eq!(
            format!("x{}", LeftOut(3)),
            "x (3 more since the last such line)"
        );
    }
}
