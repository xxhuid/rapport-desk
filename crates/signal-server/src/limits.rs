//! Rate limiting (`docs/security.md` §6.1).
//!
//! [`RateLimit`] is the interface the server uses; [`MemoryLimiter`] keeps
//! token buckets in this process. With several signal servers sharing limits
//! (stage 4), another implementation (e.g. backed by Redis) replaces it
//! without touching callers.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A token bucket: holds up to `capacity` tokens and refills continuously.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    capacity: f64,
    refill_per_s: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    /// `capacity` tokens (the burst), refilled at `per` intervals of `amount`.
    pub fn new(capacity: u32, amount: u32, per: Duration, now: Instant) -> Self {
        let refill_per_s = f64::from(amount) / per.as_secs_f64().max(f64::MIN_POSITIVE);
        Self {
            capacity: f64::from(capacity),
            refill_per_s,
            tokens: f64::from(capacity),
            last: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.refill_per_s).min(self.capacity);
        self.last = now;
    }

    /// Takes one token. On refusal returns the whole seconds to wait.
    pub fn try_take(&mut self, now: Instant) -> Result<(), u32> {
        self.refill(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            let wait = (1.0 - self.tokens) / self.refill_per_s.max(f64::MIN_POSITIVE);
            // Bounded by the configured period, so the cast cannot overflow.
            Err(wait.ceil().clamp(1.0, f64::from(u32::MAX)) as u32)
        }
    }

    /// Whether the bucket is full (and can be forgotten).
    fn is_full(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.tokens >= self.capacity
    }
}

/// A rate limit keyed by `K` (an IP, a device ID, ...).
pub trait RateLimit<K>: Send + Sync {
    /// Counts one event for `key`. On refusal returns seconds to wait.
    fn check(&self, key: &K, now: Instant) -> Result<(), u32>;
    /// Drops state that no longer limits anything.
    fn prune(&self, now: Instant);
}

/// In-memory token buckets, one per key.
#[derive(Debug)]
pub struct MemoryLimiter<K> {
    capacity: u32,
    amount: u32,
    per: Duration,
    buckets: Mutex<HashMap<K, TokenBucket>>,
}

impl<K: Eq + Hash + Clone> MemoryLimiter<K> {
    /// At most `amount` events per `per`, with bursts of `capacity`.
    pub fn new(capacity: u32, amount: u32, per: Duration) -> Self {
        Self {
            capacity,
            amount,
            per,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// `amount` events per `per`, all of which may come at once.
    pub fn per(amount: u32, per: Duration) -> Self {
        Self::new(amount, amount, per)
    }
}

impl<K: Eq + Hash + Clone + Send> RateLimit<K> for MemoryLimiter<K> {
    fn check(&self, key: &K, now: Instant) -> Result<(), u32> {
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        buckets
            .entry(key.clone())
            .or_insert_with(|| TokenBucket::new(self.capacity, self.amount, self.per, now))
            .try_take(now)
    }

    fn prune(&self, now: Instant) {
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        buckets.retain(|_, b| !b.is_full(now));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_allows_burst_then_refills() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(50, 20, Duration::from_secs(1), t0);
        for _ in 0..50 {
            assert!(b.try_take(t0).is_ok());
        }
        assert_eq!(b.try_take(t0), Err(1));
        // 20 per second: 100 ms gives back 2 tokens.
        let t1 = t0 + Duration::from_millis(100);
        assert!(b.try_take(t1).is_ok());
        assert!(b.try_take(t1).is_ok());
        assert!(b.try_take(t1).is_err());
    }

    #[test]
    fn hourly_limit_reports_wait() {
        let t0 = Instant::now();
        let l = MemoryLimiter::per(5, Duration::from_secs(3600));
        for _ in 0..5 {
            assert!(l.check(&"1.2.3.4", t0).is_ok());
        }
        let wait = l.check(&"1.2.3.4", t0).expect_err("sixth is refused");
        assert!((700..=720).contains(&wait), "{wait}");
        // Other keys are independent.
        assert!(l.check(&"5.6.7.8", t0).is_ok());
    }

    #[test]
    fn prune_forgets_idle_keys() {
        let t0 = Instant::now();
        let l = MemoryLimiter::per(2, Duration::from_secs(1));
        l.check(&1u8, t0).expect("first");
        l.prune(t0 + Duration::from_secs(5));
        assert!(l.buckets.lock().expect("lock").is_empty());
    }
}
