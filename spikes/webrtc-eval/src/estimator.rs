//! webrtc-rs' `Gcc` behind variants of our wrapper (EST env), to see which
//! change keeps the queue short after the path changes:
//!
//! - `base`: as in the product up to 0.2.0
//! - `reset`: starts anew when the path changes
//! - `guard`: backs off when packets take much longer than the quickest did,
//!   or when nothing is reported any more
//! - `both`

use rtc::interceptor::{BandwidthEstimator, EstimatorStats, Gcc, PacketReport};
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Mode {
    reset: bool,
    guard: bool,
}

impl Mode {
    pub fn from_env() -> Self {
        let v = std::env::var("EST").unwrap_or_else(|_| "base".into());
        match v.as_str() {
            "base" => Self { reset: false, guard: false },
            "reset" => Self { reset: true, guard: false },
            "guard" => Self { reset: false, guard: true },
            "both" => Self { reset: true, guard: true },
            _ => panic!("EST: base, reset, guard or both"),
        }
    }
}

/// Queueing beyond the quickest round trip that counts as congestion.
const MAX_QUEUE: Duration = Duration::from_millis(250);
/// Nothing reported for this long while video is sent: the feedback is
/// older than the library keeps its records (2 s), or lost.
const SILENCE: Duration = Duration::from_millis(1000);
const BACK_OFF: f64 = 0.7;
/// Still slow after this long at the lowest rate: the path is, not a queue.
const NEW_PATH: Duration = Duration::from_secs(2);
const RATE_WINDOW: Duration = Duration::from_millis(500);

pub struct ReportingEstimator {
    pub inner: Gcc,
    pub target: Arc<AtomicU64>,
    /// The pacer paces at whatever `target_bitrate` returns. libwebrtc paces
    /// at 2.5x the estimate so frame bursts drain quickly; webrtc-rs paces at
    /// 1x. This factor lets the experiment compare both (WRTC_PACING env).
    pub pacing_factor: f64,
    limits: (f64, f64, f64),
    mode: Mode,
    path_changed: Arc<AtomicBool>,
    was_reset: bool,
    quickest: Option<Duration>,
    /// Slow at the lowest rate since.
    lowest_since: Option<Instant>,
    arrived: VecDeque<(Instant, usize)>,
    last_report: Option<Instant>,
    last_back_off: Option<Instant>,
}

impl ReportingEstimator {
    pub fn new(limits: (f64, f64, f64), mode: Mode, target: Arc<AtomicU64>, path_changed: Arc<AtomicBool>) -> Self {
        Self {
            inner: Gcc::new(limits.0, limits.1, limits.2),
            target,
            pacing_factor: 2.5,
            limits,
            mode,
            path_changed,
            was_reset: false,
            quickest: None,
            lowest_since: None,
            arrived: VecDeque::new(),
            last_report: None,
            last_back_off: None,
        }
    }

    fn publish(&self) {
        self.target.store(self.inner.target_bitrate().to_bits(), Ordering::Relaxed);
    }

    fn start_at(&mut self, bps: f64) {
        self.inner = Gcc::new(bps, self.limits.1, self.limits.2);
    }

    fn check_reset(&mut self, now: Instant) {
        if self.mode.reset && !self.was_reset && self.path_changed.load(Ordering::Relaxed) {
            self.was_reset = true;
            self.start_at(self.limits.0);
            self.quickest = None;
            self.arrived.clear();
            self.last_report = Some(now);
        }
    }

    fn received(&mut self, now: Instant) -> f64 {
        while self.arrived.front().is_some_and(|(t, _)| now - *t > RATE_WINDOW) {
            self.arrived.pop_front();
        }
        let bytes: usize = self.arrived.iter().map(|(_, n)| n).sum();
        bytes as f64 * 8.0 / RATE_WINDOW.as_secs_f64()
    }

    /// At most once per round trip, so each step is seen before the next.
    fn back_off(&mut self, now: Instant, wait: Duration, to: f64) {
        if self.last_back_off.is_none_or(|t| now - t >= wait) && to < self.inner.target_bitrate() {
            self.last_back_off = Some(now);
            self.start_at(to.max(self.limits.1));
        }
    }
}

impl BandwidthEstimator for ReportingEstimator {
    fn on_reports(&mut self, now: Instant, reports: &[PacketReport]) {
        self.check_reset(now);
        self.inner.on_reports(now, reports);
        if self.mode.guard && !reports.is_empty() {
            self.last_report = Some(now);
            for r in reports.iter().filter(|r| r.arrived) {
                self.arrived.push_back((now, r.size));
            }
            if let Some(r) = reports.iter().rev().find(|r| r.arrived) {
                let took = now.saturating_duration_since(r.departure);
                let quickest = self.quickest.map_or(took, |q| q.min(took));
                self.quickest = Some(quickest);
                if took > quickest + MAX_QUEUE {
                    let to = self.received(now) * BACK_OFF;
                    self.back_off(now, took.max(Duration::from_millis(200)), to);
                    if self.inner.target_bitrate() > self.limits.1 * 1.2 {
                        self.lowest_since = None;
                    } else if now - *self.lowest_since.get_or_insert(now) >= NEW_PATH {
                        self.quickest = Some(took);
                        self.lowest_since = None;
                    }
                } else {
                    self.lowest_since = None;
                }
            }
        }
        self.publish();
    }
    fn target_bitrate(&self) -> f64 {
        self.inner.target_bitrate() * self.pacing_factor
    }
    fn handle_timeout(&mut self, now: Instant) {
        self.check_reset(now);
        self.inner.handle_timeout(now);
        if self.mode.guard && self.last_report.is_some_and(|t| now - t >= SILENCE) {
            let to = self.inner.target_bitrate() / 2.0;
            self.back_off(now, Duration::from_millis(500), to);
        }
        self.publish();
    }
    fn poll_timeout(&self) -> Option<Instant> {
        self.inner.poll_timeout()
    }
    fn stats(&self) -> EstimatorStats {
        self.inner.stats()
    }
}
