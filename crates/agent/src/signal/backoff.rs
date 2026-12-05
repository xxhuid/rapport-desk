//! Reconnect delays (`docs/protocol.md` §3.1): 1 s, 2 s, 4 s … capped at
//! 30 s, each with ±20 % random jitter so many agents do not reconnect in
//! lockstep after a server restart.

use std::time::Duration;

pub const MAX: Duration = Duration::from_secs(30);

#[derive(Debug, Default)]
pub struct Backoff {
    attempt: u32,
}

impl Backoff {
    /// The next delay. `random` is any uniformly distributed `u32`.
    pub fn next(&mut self, random: u32) -> Duration {
        let base = Duration::from_secs(1u64 << self.attempt.min(5)).min(MAX);
        self.attempt = self.attempt.saturating_add(1);
        jitter(base, random)
    }

    pub fn reset(&mut self) {
        self.attempt = 0;
    }
}

/// `base` scaled by a factor in [0.8, 1.2].
pub fn jitter(base: Duration, random: u32) -> Duration {
    let factor = 0.8 + 0.4 * (f64::from(random) / f64::from(u32::MAX));
    base.mul_f64(factor)
}

/// A random `u32` for jitter; not security relevant, so a failing OS RNG
/// just means no jitter.
pub fn random_u32() -> u32 {
    let mut b = [0u8; 4];
    match getrandom::fill(&mut b) {
        Ok(()) => u32::from_le_bytes(b),
        Err(_) => u32::MAX / 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doubles_up_to_the_cap() {
        let mut b = Backoff::default();
        let mid = u32::MAX / 2;
        let secs: Vec<u64> = (0..8)
            .map(|_| b.next(mid).as_secs_f64().round() as u64)
            .collect();
        assert_eq!(secs, [1, 2, 4, 8, 16, 30, 30, 30]);
        b.reset();
        assert_eq!(b.next(mid).as_secs_f64().round() as u64, 1);
    }

    #[test]
    fn jitter_stays_within_twenty_percent() {
        let base = Duration::from_secs(10);
        assert_eq!(jitter(base, 0), Duration::from_secs(8));
        assert_eq!(jitter(base, u32::MAX), Duration::from_secs(12));
        for r in [1, 12345, u32::MAX / 3, u32::MAX - 1] {
            let d = jitter(base, r);
            assert!(d >= Duration::from_secs(8) && d <= Duration::from_secs(12));
        }
    }
}
