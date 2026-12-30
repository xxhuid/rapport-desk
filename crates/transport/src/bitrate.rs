//! How fast the agent may send (`docs/stage2-congestion-design.md`).
//!
//! The library's estimator (GCC) watches whether delay *grows*. It does not
//! see a queue that is already long, and it hears nothing at all once
//! feedback takes longer than the 2 s the library remembers packets for: the
//! estimate then stays where it was and the queue never drains. [`Estimator`]
//! wraps it and looks at how long packets take.

use rtc::interceptor::{BandwidthEstimator, EstimatorStats, Gcc, PacketReport};
use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Pace at 2.5x the estimate so frame bursts drain quickly (ADR 0001).
const PACING_FACTOR: f64 = 2.5;
/// Taking this much longer than the quickest packet means a queue.
const MAX_QUEUE: Duration = Duration::from_millis(250);
/// While less than this arrives (an almost still picture) ...
const LITTLE_BPS: f64 = 5e5;
/// ... only if it lasts this long: Wi-Fi stops for a moment now and then,
/// and so little says nothing about what the path can take. With more, each
/// moment of waiting makes the queue longer.
const SLOW_FOR: Duration = Duration::from_millis(300);
/// Down to this share of what arrives, so that the queue drains.
const BACK_OFF: f64 = 0.7;
/// What arrives is measured over this time.
const RATE_WINDOW: Duration = Duration::from_millis(500);
/// A back-off is given this long to show, or a round trip if that is more.
const MIN_STEP: Duration = Duration::from_millis(200);
/// Still slow after this long at the lowest rate: the path is, no queue.
const NEW_QUICKEST: Duration = Duration::from_secs(2);
/// No feedback for this long although video is sent.
const SILENCE: Duration = Duration::from_secs(1);
/// Halve again this often while it lasts.
const SILENCE_STEP: Duration = Duration::from_millis(500);
/// Back-offs kept for the log.
const MAX_CUTS: usize = 16;

/// Bits per second.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub initial: f64,
    pub min: f64,
    pub max: f64,
}

/// Why the estimate was lowered (or started anew).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CutReason {
    /// Packets wait in a queue on the way.
    Queue,
    /// Video is sent and nothing comes back.
    NoFeedback,
    /// Another path is in use.
    NewPath,
}

impl fmt::Display for CutReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Queue => "packets queue on the way",
            Self::NoFeedback => "no feedback",
            Self::NewPath => "another path",
        })
    }
}

/// One step down, for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateCut {
    pub reason: CutReason,
    /// How long the latest packet took there and back.
    pub took_ms: Option<u32>,
    pub from_kbps: u32,
    pub to_kbps: u32,
}

/// How long packets take there and back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketTimes {
    pub quickest_ms: u32,
    pub latest_ms: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Restart {
    at: Instant,
    /// The estimate says nothing about the new path.
    anew: bool,
}

#[derive(Debug)]
struct State {
    target: f64,
    restart: Option<Restart>,
    /// The first and the last video sent since the last feedback.
    unanswered: Option<(Instant, Instant)>,
    times: Option<PacketTimes>,
    cuts: VecDeque<RateCut>,
}

/// What the estimator, owned by the library, and the [`crate::Peer`] share.
#[derive(Debug, Clone)]
pub(crate) struct RateControl {
    limits: Limits,
    state: Arc<Mutex<State>>,
}

impl RateControl {
    pub(crate) fn new(limits: Limits) -> Self {
        Self {
            limits,
            state: Arc::new(Mutex::new(State {
                target: limits.initial,
                restart: None,
                unanswered: None,
                times: None,
                cuts: VecDeque::new(),
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn estimator(&self) -> Estimator {
        Estimator {
            gcc: self.gcc(self.limits.initial),
            shared: self.clone(),
            path_since: None,
            quickest: None,
            slow_since: None,
            lowest_since: None,
            arrived: VecDeque::new(),
            last_cut: None,
            before_silence: None,
        }
    }

    fn gcc(&self, bps: f64) -> Gcc {
        Gcc::new(bps, self.limits.min, self.limits.max)
    }

    pub(crate) fn target_bps(&self) -> f64 {
        self.lock().target
    }

    pub(crate) fn times(&self) -> Option<PacketTimes> {
        self.lock().times
    }

    /// Back-offs since the last call.
    pub(crate) fn take_cuts(&self) -> Vec<RateCut> {
        self.lock().cuts.drain(..).collect()
    }

    /// Video was handed over for sending.
    pub(crate) fn sent(&self, now: Instant) {
        let mut s = self.lock();
        let first = s.unanswered.map_or(now, |(first, _)| first);
        s.unanswered = Some((first, now));
    }

    /// The connection is back after a break. `anew`: on another kind of
    /// path, about which the estimate says nothing.
    pub(crate) fn path_restarted(&self, now: Instant, anew: bool) {
        let mut s = self.lock();
        s.restart = Some(Restart { at: now, anew });
        s.unanswered = None;
        s.times = None;
        if anew {
            // At once: the encoder starts again before the next feedback.
            let from = s.target;
            s.target = self.limits.initial;
            push_cut(&mut s, CutReason::NewPath, None, from, self.limits.initial);
        }
    }
}

fn push_cut(s: &mut State, reason: CutReason, took: Option<Duration>, from: f64, to: f64) {
    if s.cuts.len() == MAX_CUTS {
        s.cuts.pop_front();
    }
    s.cuts.push_back(RateCut {
        reason,
        took_ms: took.map(ms),
        from_kbps: (from / 1000.0) as u32,
        to_kbps: (to / 1000.0) as u32,
    });
}

fn ms(d: Duration) -> u32 {
    u32::try_from(d.as_millis()).unwrap_or(u32::MAX)
}

pub(crate) struct Estimator {
    gcc: Gcc,
    shared: RateControl,
    /// Feedback about packets sent earlier is about the path before.
    path_since: Option<Instant>,
    /// The quickest packet on this path, there and back.
    quickest: Option<Duration>,
    /// Slower than [`MAX_QUEUE`] allows since.
    slow_since: Option<Instant>,
    /// Slow at the lowest rate since.
    lowest_since: Option<Instant>,
    /// Packets that arrived in the last [`RATE_WINDOW`].
    arrived: VecDeque<(Instant, usize)>,
    last_cut: Option<Instant>,
    /// The estimate before [`CutReason::NoFeedback`] lowered it.
    before_silence: Option<f64>,
}

impl Estimator {
    fn publish(&self) {
        self.shared.lock().target = self.gcc.target_bitrate();
    }

    fn check_restart(&mut self) {
        let Some(r) = self.shared.lock().restart.take() else {
            return;
        };
        if r.anew {
            self.gcc = self.shared.gcc(self.shared.limits.initial);
            self.before_silence = None;
        }
        self.path_since = Some(r.at);
        self.quickest = None;
        self.slow_since = None;
        self.lowest_since = None;
        self.arrived.clear();
        self.last_cut = None;
    }

    /// Lowers the estimate to `to`, if that is lower.
    fn cut(&mut self, now: Instant, reason: CutReason, took: Option<Duration>, to: f64) {
        let from = self.gcc.target_bitrate();
        let to = to.max(self.shared.limits.min);
        if to >= from {
            return;
        }
        self.last_cut = Some(now);
        self.gcc = self.shared.gcc(to);
        push_cut(&mut self.shared.lock(), reason, took, from, to);
    }

    fn may_cut(&self, now: Instant, step: Duration) -> bool {
        self.last_cut
            .is_none_or(|t| now.saturating_duration_since(t) >= step)
    }

    fn arriving_bps(&mut self, now: Instant) -> f64 {
        while self
            .arrived
            .front()
            .is_some_and(|(t, _)| now.saturating_duration_since(*t) > RATE_WINDOW)
        {
            self.arrived.pop_front();
        }
        let bytes: usize = self.arrived.iter().map(|(_, n)| n).sum();
        bytes as f64 * 8.0 / RATE_WINDOW.as_secs_f64()
    }

    /// `took`: the latest packet that arrived, there and back.
    fn check_queue(&mut self, now: Instant, took: Duration) {
        let quickest = self.quickest.map_or(took, |q| q.min(took));
        self.quickest = Some(quickest);
        let slow = took > quickest + MAX_QUEUE;
        if let Some(before) = self.before_silence.take()
            && !slow
        {
            // Nothing got through for a moment. Out of a queue, the first
            // packets to be reported again would have been slow.
            self.gcc = self.shared.gcc(before);
        }
        if !slow {
            self.slow_since = None;
            self.lowest_since = None;
            return;
        }
        let since = *self.slow_since.get_or_insert(now);
        let arriving = self.arriving_bps(now);
        if arriving < LITTLE_BPS && now.saturating_duration_since(since) < SLOW_FOR {
            return;
        }
        if self.may_cut(now, took.max(MIN_STEP)) {
            self.cut(now, CutReason::Queue, Some(took), arriving * BACK_OFF);
        }
        if self.gcc.target_bitrate() > self.shared.limits.min * 1.2 {
            self.lowest_since = None;
        } else if now.saturating_duration_since(*self.lowest_since.get_or_insert(now))
            >= NEW_QUICKEST
        {
            self.quickest = Some(took);
            self.slow_since = None;
            self.lowest_since = None;
        }
    }

    /// Only while video keeps being sent: a still picture needs none, and
    /// then nothing comes back either.
    fn check_silence(&mut self, now: Instant) {
        let Some((first, last)) = self.shared.lock().unanswered else {
            return;
        };
        if now.saturating_duration_since(first) < SILENCE
            || last.saturating_duration_since(first) < SILENCE_STEP
            || now.saturating_duration_since(last) >= SILENCE_STEP
            || !self.may_cut(now, SILENCE_STEP)
        {
            return;
        }
        let from = self.gcc.target_bitrate();
        self.before_silence.get_or_insert(from);
        self.cut(now, CutReason::NoFeedback, None, from / 2.0);
    }
}

impl BandwidthEstimator for Estimator {
    fn on_reports(&mut self, now: Instant, reports: &[PacketReport]) {
        self.check_restart();
        // In send order: what was sent before the path changed comes first.
        let old = self
            .path_since
            .map_or(0, |t| reports.partition_point(|r| r.departure < t));
        let reports = &reports[old..];
        if reports.is_empty() {
            return;
        }
        self.shared.lock().unanswered = None;
        self.gcc.on_reports(now, reports);
        for r in reports.iter().filter(|r| r.arrived) {
            self.arrived.push_back((now, r.size));
        }
        if let Some(r) = reports.iter().rev().find(|r| r.arrived) {
            let took = now.saturating_duration_since(r.departure);
            self.check_queue(now, took);
            self.shared.lock().times = self.quickest.map(|q| PacketTimes {
                quickest_ms: ms(q),
                latest_ms: ms(took),
            });
        }
        self.publish();
    }

    fn target_bitrate(&self) -> f64 {
        // The pacer paces at whatever this returns.
        self.gcc.target_bitrate() * PACING_FACTOR
    }

    fn handle_timeout(&mut self, now: Instant) {
        self.check_restart();
        self.gcc.handle_timeout(now);
        self.check_silence(now);
        self.publish();
    }

    fn poll_timeout(&self) -> Option<Instant> {
        self.gcc.poll_timeout()
    }

    fn stats(&self) -> EstimatorStats {
        self.gcc.stats()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtc::rtcp::transport_feedbacks::cc_feedback_report::Ecn;

    const LIMITS: Limits = Limits {
        initial: 1e6,
        min: 3e5,
        max: 20e6,
    };
    const STEP: Duration = Duration::from_millis(50);

    /// An estimator with virtual time; feedback comes every 50 ms.
    struct Sim {
        ctl: RateControl,
        est: Estimator,
        start: Instant,
        now: Instant,
        next_id: u64,
    }

    impl Sim {
        fn new(start_bps: f64) -> Self {
            let ctl = RateControl::new(LIMITS);
            let mut est = ctl.estimator();
            est.gcc = ctl.gcc(start_bps);
            // Leaves room to go back from the start of the virtual time.
            let now = Instant::now() + Duration::from_secs(60);
            let s = Self {
                ctl,
                est,
                start: now,
                now,
                next_id: 0,
            };
            s.est.publish();
            s
        }

        /// Feedback on what arrived in 50 ms at `bps`, each packet having
        /// taken `took`.
        fn feedback(&mut self, took: Duration, bps: f64) {
            let bytes = bps / 8.0 * STEP.as_secs_f64();
            let count = (bytes / 1200.0).ceil().max(1.0) as u32;
            let reports: Vec<PacketReport> = (0..count)
                .map(|i| {
                    let ahead = STEP * (count - 1 - i) / count;
                    let departure = self.now - took - ahead;
                    self.next_id += 1;
                    PacketReport {
                        ssrc: 1,
                        id: self.next_id,
                        rtp_sequence_number: self.next_id as u16,
                        is_twcc: true,
                        twcc_sequence_number: self.next_id as u16,
                        size: (bytes / f64::from(count)) as usize,
                        arrived: true,
                        departure,
                        // Steady: no growth for the library to see.
                        arrival: Some(Duration::from_secs(60) + (self.now - self.start) - ahead),
                        ecn: Ecn::NotEct,
                    }
                })
                .collect();
            self.est.on_reports(self.now, &reports);
        }

        fn run(&mut self, time: Duration, took: Duration, bps: f64) {
            let end = self.now + time;
            while self.now < end {
                self.now += STEP;
                self.ctl.sent(self.now);
                self.feedback(took, bps);
                self.est.handle_timeout(self.now);
            }
        }

        /// Video is sent (or not) and nothing comes back.
        fn silence(&mut self, time: Duration, sending: bool) {
            let end = self.now + time;
            while self.now < end {
                self.now += STEP;
                if sending {
                    self.ctl.sent(self.now);
                }
                self.est.handle_timeout(self.now);
            }
        }

        fn target(&self) -> f64 {
            self.ctl.target_bps()
        }

        fn reasons(&self) -> Vec<CutReason> {
            self.ctl.take_cuts().iter().map(|c| c.reason).collect()
        }
    }

    fn millis(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn a_long_queue_lowers_the_rate_below_what_arrives() {
        let mut s = Sim::new(10e6);
        s.run(millis(1000), millis(50), 3e6);
        assert!(s.reasons().is_empty());

        // Constant delay: the library alone would keep going up.
        s.run(millis(400), millis(400), 3e6);
        let cuts = s.ctl.take_cuts();
        assert_eq!(cuts.len(), 1, "{cuts:?}");
        assert_eq!(cuts[0].reason, CutReason::Queue);
        assert_eq!(cuts[0].took_ms, Some(400));
        assert!((1_700..=2_400).contains(&cuts[0].to_kbps), "{:?}", cuts[0]);
        assert!(s.target() < 2.5e6);
        let t = s.ctl.times().unwrap();
        assert_eq!((t.quickest_ms, t.latest_ms), (50, 400));
    }

    #[test]
    fn each_step_down_is_given_a_round_trip() {
        let mut s = Sim::new(10e6);
        s.run(millis(500), millis(50), 5e6);
        // Arriving ever slower: each step has something to lower.
        let mut bps = 4e6;
        for _ in 0..40 {
            s.run(millis(50), millis(1000), bps);
            bps *= 0.93;
        }
        let cuts = s.reasons();
        assert_eq!(cuts, [CutReason::Queue; 2]);
    }

    #[test]
    fn a_short_stop_of_the_network_changes_nothing() {
        let mut s = Sim::new(5e6);
        s.run(millis(1000), millis(20), 1e5);
        let before = s.target();
        s.run(millis(250), millis(400), 1e5);
        s.run(millis(500), millis(20), 1e5);
        assert!(s.reasons().is_empty());
        assert!(s.target() >= before * 0.8, "{} {before}", s.target());
    }

    #[test]
    fn with_much_to_send_a_queue_is_acted_on_at_once() {
        let mut s = Sim::new(5e6);
        s.run(millis(1000), millis(20), 3e6);
        s.run(STEP, millis(400), 3e6);
        assert_eq!(s.reasons(), [CutReason::Queue]);
    }

    #[test]
    fn no_feedback_while_sending_halves_the_rate_again_and_again() {
        let mut s = Sim::new(8e6);
        s.run(millis(200), millis(50), 8e6);
        s.silence(millis(900), true);
        assert!(s.reasons().is_empty());
        s.silence(millis(200), true);
        assert_eq!(s.reasons(), [CutReason::NoFeedback]);
        s.silence(millis(5000), true);
        assert_eq!(s.target(), LIMITS.min);
    }

    #[test]
    fn a_still_picture_needs_no_feedback() {
        let mut s = Sim::new(8e6);
        s.run(millis(200), millis(50), 8e6);
        let before = s.target();
        s.silence(millis(5000), false);
        // One frame now and then, e.g. a keyframe on request.
        s.ctl.sent(s.now);
        s.silence(millis(3000), false);
        assert!(s.reasons().is_empty());
        assert_eq!(s.target(), before);
    }

    #[test]
    fn the_rate_comes_back_after_a_short_break() {
        let mut s = Sim::new(8e6);
        s.run(millis(200), millis(50), 8e6);
        let before = s.target();
        s.silence(millis(4000), true);
        assert!(s.target() < 1e6);
        s.run(STEP, millis(50), 1e6);
        assert!(s.target() >= before * 0.9, "{} {before}", s.target());
    }

    #[test]
    fn feedback_out_of_a_queue_does_not_bring_the_rate_back() {
        let mut s = Sim::new(8e6);
        s.run(millis(200), millis(50), 8e6);
        s.silence(millis(4000), true);
        s.run(millis(1000), millis(1500), 1e6);
        assert!(s.target() < 1e6, "{}", s.target());
    }

    #[test]
    fn a_longer_path_is_accepted() {
        let mut s = Sim::new(1e6);
        s.run(millis(500), millis(20), 1e6);
        // Slow however little is sent.
        s.run(millis(4000), millis(400), 3e5);
        assert_eq!(s.ctl.times().unwrap().quickest_ms, 400);
        s.reasons();
        s.run(millis(3000), millis(400), 3e5);
        assert!(s.reasons().is_empty());
        assert!(s.target() > LIMITS.min);
    }

    #[test]
    fn another_path_starts_anew_and_ignores_old_packets() {
        let mut s = Sim::new(15e6);
        s.run(millis(500), millis(10), 5e6);
        s.ctl.path_restarted(s.now, true);
        // At once, before the library calls again.
        assert_eq!(s.target(), LIMITS.initial);
        assert_eq!(s.ctl.times(), None);
        assert_eq!(s.reasons(), [CutReason::NewPath]);

        // Sent before the change.
        s.now += STEP;
        s.feedback(millis(200), 5e6);
        assert_eq!(s.ctl.times(), None);
        assert_eq!(s.target(), LIMITS.initial);

        s.run(millis(600), millis(300), 1e6);
        assert_eq!(s.ctl.times().unwrap().quickest_ms, 300);
        assert!(s.reasons().is_empty());
    }

    #[test]
    fn the_same_kind_of_path_keeps_the_rate() {
        let mut s = Sim::new(8e6);
        s.run(millis(200), millis(10), 8e6);
        let before = s.target();
        // Halved before the break was noticed.
        s.silence(millis(3000), true);
        assert!(s.target() < before / 2.0);
        s.ctl.path_restarted(s.now, false);
        s.run(millis(500), millis(40), 5e6);
        assert!(s.target() >= before * 0.9, "{} {before}", s.target());
        // What the new path takes counts, not what the old one took.
        assert_eq!(s.ctl.times().unwrap().quickest_ms, 40);
    }

    #[test]
    fn unread_steps_are_bounded() {
        let ctl = RateControl::new(LIMITS);
        for _ in 0..100 {
            ctl.path_restarted(Instant::now(), true);
        }
        assert_eq!(ctl.take_cuts().len(), MAX_CUTS);
    }
}
