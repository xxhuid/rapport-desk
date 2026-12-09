//! The picture pipeline (`docs/stage2-agent-design.md` §7): one capture +
//! encode thread, shared by subscriptions.
//!
//! * The thread starts with the first subscription and stops when the last
//!   one is dropped (DXGI and the encoder are released).
//! * Each subscription has a bounded video queue ([`VIDEO_QUEUE`]). When it
//!   is full the frame is dropped for that subscriber, which then skips
//!   frames until the next keyframe (requested at once): frames after a
//!   lost one cannot be decoded before a keyframe anyway.
//! * Bitrate and height come from the subscriptions; the encoder uses the
//!   lowest target and the lowest height among them.
//! * Frames stay in this process (tokio channels), security rule 1.
//!
//! Platform code sits behind [`FrameSource`]; tests use a synthetic one.

pub mod quality;
#[cfg(windows)]
pub mod windows;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rapport_protocol::v1::QualityMode;
use tokio::sync::{mpsc, watch};

use quality::ResolutionPolicy;

/// Frames queued per subscriber before frames are dropped.
pub const VIDEO_QUEUE: usize = 4;
/// The encoder targets this fraction of the bandwidth estimate (ADR 0001).
pub const ENCODER_HEADROOM: f64 = 0.85;
pub const MIN_KBPS: u32 = 300;

/// One encoded H.264 access unit. Shared between subscribers, not copied.
#[derive(Debug, Clone)]
pub struct VideoFrame {
    pub data: Arc<[u8]>,
    /// Frame duration for the RTP timestamps.
    pub duration: Duration,
    pub keyframe: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorShape {
    pub width: u32,
    pub height: u32,
    pub hotspot: (u32, u32),
    /// `width * height * 4` bytes of straight RGBA.
    pub rgba: Arc<[u8]>,
}

/// Cursor position, normalized to 0..=65535 on the display (protocol §8.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorPos {
    pub display_id: u32,
    pub x: u32,
    pub y: u32,
    pub visible: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopState {
    Available,
    /// Windows shows the secure desktop (UAC, lock screen): not capturable
    /// from the user session (stage 3 service).
    Secure,
}

/// What a [`FrameSource`] produces.
#[derive(Debug)]
pub enum SourceOutput {
    Video(VideoFrame),
    CursorShape(CursorShape),
    CursorPos(CursorPos),
    Desktop(DesktopState),
}

/// Settings the source reads on its thread; written by the pipeline.
#[derive(Debug)]
pub struct Control {
    stop: AtomicBool,
    keyframe: AtomicBool,
    display_id: AtomicU32,
    max_height: AtomicU32,
    target_kbps: AtomicU32,
}

impl Control {
    fn new() -> Self {
        Self {
            stop: AtomicBool::new(true),
            keyframe: AtomicBool::new(true),
            display_id: AtomicU32::new(0),
            max_height: AtomicU32::new(1080),
            target_kbps: AtomicU32::new(MIN_KBPS),
        }
    }

    /// The source returns from [`FrameSource::run`] once this is true.
    pub fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// Whether the next frame must be a keyframe; clears the request.
    pub fn take_keyframe(&self) -> bool {
        self.keyframe.swap(false, Ordering::Relaxed)
    }

    pub fn keyframe_pending(&self) -> bool {
        self.keyframe.load(Ordering::Relaxed)
    }

    pub fn request_keyframe(&self) {
        self.keyframe.store(true, Ordering::Relaxed);
    }

    pub fn display_id(&self) -> u32 {
        self.display_id.load(Ordering::Relaxed)
    }

    /// Maximum encoded height (the screen's own height when smaller).
    pub fn max_height(&self) -> u32 {
        self.max_height.load(Ordering::Relaxed)
    }

    pub fn target_kbps(&self) -> u32 {
        self.target_kbps.load(Ordering::Relaxed)
    }
}

/// Capture + encode. Runs on the pipeline's thread, which it may keep
/// platform objects on (COM).
pub trait FrameSource: Send {
    /// Produces output until `ctl.stopped()`. Follows the display, height,
    /// bitrate and keyframe requests in `ctl`. An error ends every
    /// subscription's video.
    fn run(
        &mut self,
        ctl: &Control,
        out: &mut dyn FnMut(SourceOutput),
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>;
}

type SourceFactory = dyn Fn() -> Box<dyn FrameSource> + Send + Sync;

/// Per-subscription limits.
#[derive(Debug, Clone, Copy)]
pub struct StreamLimits {
    /// Operator ceiling on the bitrate.
    pub max_kbps: u32,
    /// Bandwidth to assume before the first estimate.
    pub start_kbps: u32,
    /// Operator ceiling on the encoded height (`quality::NATIVE`: none).
    pub max_height: u32,
    pub quality: QualityMode,
}

struct Sub {
    /// `None` once the source failed: the receiver then ends.
    video: Option<mpsc::Sender<VideoFrame>>,
    awaiting_keyframe: bool,
    limits: StreamLimits,
    /// Ceiling after the controller's `QualitySettings.max_bitrate_kbps`.
    max_kbps: u32,
    target_kbps: u32,
    height: u32,
    policy: ResolutionPolicy,
}

#[derive(Default)]
struct State {
    subs: HashMap<u64, Sub>,
    next_id: u64,
    /// A capture thread exists and has not ended on its own.
    running: bool,
    /// The last subscription left; the thread was told to stop.
    stopping: bool,
}

struct Inner {
    ctl: Control,
    state: Mutex<State>,
    cursor_shape: watch::Sender<Option<CursorShape>>,
    cursor_pos: watch::Sender<Option<CursorPos>>,
    desktop: watch::Sender<DesktopState>,
}

impl Inner {
    fn state(&self) -> MutexGuard<'_, State> {
        // Every update leaves the state consistent, so a panic elsewhere
        // while holding the lock does not make it unusable.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Lowest target and height over the subscriptions.
    fn apply_limits(&self, st: &State) {
        if let Some(kbps) = st.subs.values().map(|s| s.target_kbps).min() {
            self.ctl.target_kbps.store(kbps, Ordering::Relaxed);
        }
        if let Some(h) = st.subs.values().map(|s| s.height).min() {
            self.ctl.max_height.store(h, Ordering::Relaxed);
        }
    }

    fn dispatch(&self, out: SourceOutput) {
        match out {
            SourceOutput::Video(f) => self.dispatch_video(&f),
            SourceOutput::CursorShape(s) => {
                self.cursor_shape.send_replace(Some(s));
            }
            SourceOutput::CursorPos(p) => {
                self.cursor_pos.send_replace(Some(p));
            }
            SourceOutput::Desktop(d) => {
                self.desktop.send_if_modified(|cur| {
                    let changed = *cur != d;
                    *cur = d;
                    changed
                });
            }
        }
    }

    fn dispatch_video(&self, f: &VideoFrame) {
        let mut st = self.state();
        let mut want_keyframe = false;
        for sub in st.subs.values_mut() {
            let Some(tx) = &sub.video else { continue };
            if sub.awaiting_keyframe && !f.keyframe {
                continue;
            }
            match tx.try_send(f.clone()) {
                Ok(()) => sub.awaiting_keyframe = false,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    sub.awaiting_keyframe = true;
                    want_keyframe = true;
                }
                // The subscription is being dropped.
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
        if want_keyframe {
            self.ctl.request_keyframe();
        }
    }

    /// The thread ended. On error every subscription's video ends.
    fn thread_ended(&self, failed: bool) {
        let mut st = self.state();
        st.running = false;
        if failed {
            for sub in st.subs.values_mut() {
                sub.video = None;
            }
        }
    }
}

/// See the module docs. Cheap to share through `Arc`.
pub struct MediaPipeline {
    inner: Arc<Inner>,
    source: Arc<SourceFactory>,
    /// Serializes starting and stopping the thread.
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl MediaPipeline {
    /// `source` makes a fresh source each time the thread starts.
    pub fn new(source: impl Fn() -> Box<dyn FrameSource> + Send + Sync + 'static) -> Self {
        Self {
            inner: Arc::new(Inner {
                ctl: Control::new(),
                state: Mutex::new(State::default()),
                cursor_shape: watch::channel(None).0,
                cursor_pos: watch::channel(None).0,
                desktop: watch::channel(DesktopState::Available).0,
            }),
            source: Arc::new(source),
            thread: Mutex::new(None),
        }
    }

    /// Subscribes to `display_id`. Starts the thread if needed; that may
    /// wait for a stopping thread to finish (normally well under a second).
    ///
    /// The pipeline captures one display at a time: stage 2 has a single
    /// subscriber, so the latest choice applies to everyone.
    pub fn subscribe(&self, display_id: u32, limits: StreamLimits, now: Instant) -> Subscription {
        let mut thread = self.thread.lock().unwrap_or_else(PoisonError::into_inner);
        let (tx, rx) = mpsc::channel(VIDEO_QUEUE);
        let mut policy = ResolutionPolicy::new(limits.max_height);
        policy.set_mode(limits.quality);
        let height = policy.update(now, limits.start_kbps);
        let max_kbps = limits.max_kbps.max(MIN_KBPS);
        let sub = Sub {
            video: Some(tx),
            // A late joiner needs a keyframe to start decoding.
            awaiting_keyframe: true,
            limits,
            max_kbps,
            target_kbps: headroom(limits.start_kbps).clamp(MIN_KBPS, max_kbps),
            height,
            policy,
        };
        let (id, start) = {
            let mut st = self.inner.state();
            let id = st.next_id;
            st.next_id += 1;
            st.subs.insert(id, sub);
            self.inner.apply_limits(&st);
            (id, !st.running || st.stopping)
        };
        self.inner
            .ctl
            .display_id
            .store(display_id, Ordering::Relaxed);
        self.inner.ctl.request_keyframe();
        if start {
            if let Some(old) = thread.take() {
                // It saw the stop flag; it holds no lock we hold.
                let _ = old.join();
            }
            {
                let mut st = self.inner.state();
                st.running = true;
                st.stopping = false;
            }
            self.inner.cursor_shape.send_replace(None);
            self.inner.cursor_pos.send_replace(None);
            self.inner.desktop.send_replace(DesktopState::Available);
            self.inner.ctl.stop.store(false, Ordering::Relaxed);
            let inner = self.inner.clone();
            let source = self.source.clone();
            *thread = Some(std::thread::spawn(move || {
                let mut src = source();
                let result = src.run(&inner.ctl, &mut |o| inner.dispatch(o));
                if let Err(e) = &result {
                    tracing::error!("capture stopped: {e}");
                }
                inner.thread_ended(result.is_err());
            }));
        }
        // A new subscriber also needs the current cursor and desktop state.
        let mut cursor_shape = self.inner.cursor_shape.subscribe();
        let mut cursor_pos = self.inner.cursor_pos.subscribe();
        let mut desktop = self.inner.desktop.subscribe();
        cursor_shape.mark_changed();
        cursor_pos.mark_changed();
        desktop.mark_changed();
        Subscription {
            id,
            inner: self.inner.clone(),
            video: rx,
            cursor_shape,
            cursor_pos,
            desktop,
        }
    }

    /// Whether the capture thread is running.
    #[cfg(test)]
    pub fn is_running(&self) -> bool {
        let st = self.inner.state();
        st.running && !st.stopping
    }
}

impl Drop for MediaPipeline {
    fn drop(&mut self) {
        self.inner.ctl.stop.store(true, Ordering::Relaxed);
        let handle = self
            .thread
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(h) = handle {
            let _ = h.join();
        }
    }
}

fn headroom(kbps: u32) -> u32 {
    (f64::from(kbps) * ENCODER_HEADROOM) as u32
}

/// What [`Subscription::next`] yields.
#[derive(Debug)]
pub enum MediaEvent {
    Video(VideoFrame),
    CursorShape(CursorShape),
    CursorPos(CursorPos),
    Desktop(DesktopState),
}

/// A subscriber's view of the pipeline. Dropping it unsubscribes.
pub struct Subscription {
    id: u64,
    inner: Arc<Inner>,
    pub video: mpsc::Receiver<VideoFrame>,
    pub cursor_shape: watch::Receiver<Option<CursorShape>>,
    pub cursor_pos: watch::Receiver<Option<CursorPos>>,
    pub desktop: watch::Receiver<DesktopState>,
}

impl Subscription {
    fn update(&self, f: impl FnOnce(&mut Sub)) {
        let mut st = self.inner.state();
        if let Some(sub) = st.subs.get_mut(&self.id) {
            f(sub);
        }
        self.inner.apply_limits(&st);
    }

    /// The next video frame or state change. `None` once the video ended
    /// (the capture failed).
    pub async fn next(&mut self) -> Option<MediaEvent> {
        // The watch senders live as long as `inner`, which this holds, so
        // `changed()` does not fail.
        loop {
            tokio::select! {
                f = self.video.recv() => return f.map(MediaEvent::Video),
                Ok(()) = self.desktop.changed() => {
                    return Some(MediaEvent::Desktop(*self.desktop.borrow_and_update()));
                }
                Ok(()) = self.cursor_shape.changed() => {
                    if let Some(s) = self.cursor_shape.borrow_and_update().clone() {
                        return Some(MediaEvent::CursorShape(s));
                    }
                }
                Ok(()) = self.cursor_pos.changed() => {
                    if let Some(p) = *self.cursor_pos.borrow_and_update() {
                        return Some(MediaEvent::CursorPos(p));
                    }
                }
            }
        }
    }

    pub fn request_keyframe(&self) {
        self.inner.ctl.request_keyframe();
    }

    pub fn select_display(&self, display_id: u32) {
        self.inner
            .ctl
            .display_id
            .store(display_id, Ordering::Relaxed);
        self.inner.ctl.request_keyframe();
    }

    /// The controller's `QualitySettings`: mode (`Unspecified` keeps the
    /// current one) and bitrate ceiling (0: no limit from the controller;
    /// never above the operator's).
    pub fn set_quality(&self, mode: QualityMode, max_bitrate_kbps: u32) {
        self.update(|s| {
            if mode != QualityMode::Unspecified {
                s.policy.set_mode(mode);
            }
            let operator = s.limits.max_kbps.max(MIN_KBPS);
            s.max_kbps = match max_bitrate_kbps {
                0 => operator,
                k => k.clamp(MIN_KBPS, operator),
            };
            s.target_kbps = s.target_kbps.clamp(MIN_KBPS, s.max_kbps);
        });
    }

    #[cfg_attr(not(feature = "dev-lan"), allow(dead_code))]
    pub fn quality_mode(&self) -> QualityMode {
        let st = self.inner.state();
        st.subs
            .get(&self.id)
            .map_or(QualityMode::QualityAuto, |s| s.policy.mode())
    }

    /// The transport's bandwidth estimate; call periodically.
    pub fn update_bandwidth(&self, now: Instant, bwe_kbps: u32) {
        self.update(|s| {
            s.target_kbps = headroom(bwe_kbps).clamp(MIN_KBPS, s.max_kbps);
            s.height = s.policy.update(now, bwe_kbps);
        });
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let mut st = self.inner.state();
        st.subs.remove(&self.id);
        if st.subs.is_empty() && st.running {
            st.stopping = true;
            self.inner.ctl.stop.store(true, Ordering::Relaxed);
        } else {
            self.inner.apply_limits(&st);
        }
    }
}

#[cfg(test)]
mod tests;
