//! Whether a session is waiting for signaling
//! (`docs/stage2-ice-recovery-design.md` §13.5).
//!
//! An interrupted session comes back through an ICE restart, which goes
//! over signaling, and both sides give up after half a minute. While one
//! waits, the signaling client connects in a hurry; otherwise it keeps its
//! ordinary, patient pace.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

/// A sealed message of a session shows for this long that it needs
/// signaling: a controller tries again every 4 s, at most 8 s.
const RELAY_WINDOW: Duration = Duration::from_secs(10);
/// Such messages count only this long after signaling was lost, twice what
/// a controller spends on a recovery: any program of this user could send
/// them all day.
const RELAY_LIMIT: Duration = Duration::from_secs(60);

#[derive(Debug)]
pub(super) struct Urgency {
    /// Sessions controlling this computer that are recovering.
    recovering: AtomicUsize,
    /// When a session last sent a sealed message, or tried to: this
    /// computer's own controller sessions report no recovery, but their ICE
    /// restarts pass through here.
    relayed: Mutex<Option<Instant>>,
    /// Since when signaling is lost; `None` while online.
    offline_since: Mutex<Option<Instant>>,
    changed: Notify,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Urgency {
    /// Not online yet.
    pub fn new() -> Self {
        Self {
            recovering: AtomicUsize::new(0),
            relayed: Mutex::new(None),
            offline_since: Mutex::new(Some(Instant::now())),
            changed: Notify::new(),
        }
    }

    pub fn is_urgent(&self) -> bool {
        self.recovering.load(Ordering::SeqCst) > 0
            || (lock(&self.relayed).is_some_and(|t| t.elapsed() < RELAY_WINDOW)
                && lock(&self.offline_since).is_none_or(|t| t.elapsed() < RELAY_LIMIT))
    }

    /// How long signaling has been lost, if a session here is waiting for it.
    pub fn waited(&self) -> Option<Duration> {
        if self.recovering.load(Ordering::SeqCst) == 0 {
            return None;
        }
        lock(&self.offline_since).map(|t| t.elapsed())
    }

    pub fn set_online(&self, online: bool) {
        *lock(&self.offline_since) = (!online).then(Instant::now);
    }

    pub fn relayed(&self) {
        *lock(&self.relayed) = Some(Instant::now());
        self.changed.notify_one();
    }

    /// Until something was reported. One task may wait at a time; a report
    /// made while it does not is kept for the next call.
    pub async fn changed(&self) {
        self.changed.notified().await;
    }

    /// Runs `fut` for at most `patient`, or `hurried` while it is urgent;
    /// `None` when the time is up.
    pub async fn within<T>(
        &self,
        patient: Duration,
        hurried: Duration,
        fut: impl Future<Output = T>,
    ) -> Option<T> {
        let started = Instant::now();
        tokio::pin!(fut);
        loop {
            let limit = if self.is_urgent() { hurried } else { patient };
            tokio::select! {
                biased;
                r = &mut fut => return Some(r),
                () = tokio::time::sleep_until(started + limit) => return None,
                () = self.changed() => {}
            }
        }
    }
}

/// Held by a session while it recovers.
#[derive(Debug)]
pub struct Hurry(Arc<Urgency>);

impl Hurry {
    pub(super) fn new(urgency: &Arc<Urgency>) -> Self {
        urgency.recovering.fetch_add(1, Ordering::SeqCst);
        urgency.changed.notify_one();
        Self(urgency.clone())
    }
}

impl Drop for Hurry {
    fn drop(&mut self) {
        self.0.recovering.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    #[tokio::test(start_paused = true)]
    async fn it_is_urgent_while_any_session_recovers() {
        let u = Arc::new(Urgency::new());
        assert!(!u.is_urgent());
        let (a, b) = (Hurry::new(&u), Hurry::new(&u));
        drop(a);
        tokio::time::advance(S * 60).await;
        assert!(u.is_urgent());
        drop(b);
        assert!(!u.is_urgent());
    }

    #[tokio::test(start_paused = true)]
    async fn the_time_without_signaling_counts_only_for_a_recovering_session() {
        let u = Arc::new(Urgency::new());
        u.set_online(true);
        let h = Hurry::new(&u);
        assert_eq!(u.waited(), None);
        u.set_online(false);
        tokio::time::advance(S * 7).await;
        assert_eq!(u.waited(), Some(S * 7));
        drop(h);
        assert_eq!(u.waited(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_relayed_message_counts_for_ten_seconds() {
        let u = Urgency::new();
        u.relayed();
        tokio::time::advance(S * 9).await;
        assert!(u.is_urgent());
        u.relayed();
        tokio::time::advance(S * 9).await;
        assert!(u.is_urgent());
        tokio::time::advance(S).await;
        assert!(!u.is_urgent());
    }

    #[tokio::test(start_paused = true)]
    async fn relayed_messages_count_only_a_minute_after_signaling_was_lost() {
        let u = Arc::new(Urgency::new());
        u.set_online(true);
        tokio::time::advance(S * 1000).await;
        u.set_online(false);
        for s in 0..90 {
            u.relayed();
            assert_eq!(u.is_urgent(), s < 60, "at {s} s");
            tokio::time::advance(S).await;
        }
        // A session that recovers here is no message: it always counts.
        let hurry = Hurry::new(&u);
        assert!(u.is_urgent());
        drop(hurry);
        u.set_online(true);
        u.set_online(false);
        u.relayed();
        assert!(u.is_urgent());
    }

    #[tokio::test(start_paused = true)]
    async fn the_time_limit_shrinks_when_it_becomes_urgent() {
        let u = Arc::new(Urgency::new());
        let started = Instant::now();
        let never = std::future::pending::<()>;
        assert_eq!(u.within(S * 10, S * 4, never()).await, None);
        assert_eq!(started.elapsed(), S * 10);

        let started = Instant::now();
        let (r, _hurry) = tokio::join!(u.within(S * 10, S * 4, never()), async {
            tokio::time::sleep(S * 2).await;
            Hurry::new(&u)
        });
        assert_eq!(r, None);
        assert_eq!(started.elapsed(), S * 4);
        assert_eq!(u.within(S * 10, S * 4, async { 7 }).await, Some(7));
    }
}
