//! Shared video source for the decode/display spike: live screen capture +
//! hardware encode (the real `rapport-capture` / `rapport-encoder` crates),
//! plus end-to-end latency bookkeeping.
//!
//! Every encoded frame gets an id. The display side calls [`Stats::shown`]
//! with that id once the frame is on its way to the screen; the latency is
//! measured from the moment capture obtained the image, in one process, so
//! no clock sync is needed.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct Produced {
    pub id: u32,
    pub data: Vec<u8>,
    pub keyframe: bool,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct SourceConfig {
    pub max_height: u32,
    pub kbps: u32,
    pub fps: u32,
}

#[derive(Default)]
struct Inner {
    captured: HashMap<u32, Instant>,
    encode_ms: Vec<f64>,
    shown_ms: Vec<f64>,
    produced: u32,
    shown: u32,
    all_shown_ms: Vec<f64>,
}

/// Latency statistics shared between producer and display.
#[derive(Default)]
pub struct Stats {
    inner: Mutex<Inner>,
    pub force_keyframe: AtomicBool,
}

impl Stats {
    fn produced(&self, id: u32, captured_at: Instant, encode: Duration) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.captured.insert(id, captured_at);
        g.encode_ms.push(encode.as_secs_f64() * 1000.0);
        g.produced += 1;
        if g.captured.len() > 4000 {
            let min = id.saturating_sub(2000);
            g.captured.retain(|k, _| *k >= min);
        }
    }

    /// Call when frame `id` has been handed to the compositor.
    pub fn shown(&self, id: u32) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(t) = g.captured.remove(&id) {
            let ms = t.elapsed().as_secs_f64() * 1000.0;
            g.shown_ms.push(ms);
            g.all_shown_ms.push(ms);
            g.shown += 1;
        }
    }

    /// One line per second; resets the per-second counters.
    pub fn report_line(&self, sec: u32) -> String {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (e50, _) = pct(&mut g.encode_ms);
        let (s50, smax) = pct(&mut g.shown_ms);
        let line = format!(
            "{sec:>4} | produced {:>3} shown {:>3} | encode p50 {e50:>5.1} ms | capture->shown p50 {s50:>6.1} max {smax:>6.1} ms",
            g.produced, g.shown
        );
        g.encode_ms.clear();
        g.shown_ms.clear();
        g.produced = 0;
        g.shown = 0;
        line
    }

    pub fn summary(&self) -> String {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let v = &mut g.all_shown_ms;
        v.sort_by(|a, b| a.total_cmp(b));
        let p = |q: f64| v.get(((v.len().max(1) - 1) as f64 * q) as usize).copied().unwrap_or(f64::NAN);
        format!(
            "frames shown {} | capture->shown p50 {:.1} p95 {:.1} p99 {:.1} max {:.1} ms",
            v.len(),
            p(0.5),
            p(0.95),
            p(0.99),
            p(1.0)
        )
    }
}

fn pct(v: &mut [f64]) -> (f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v.get(v.len() / 2).copied().unwrap_or(f64::NAN), v.last().copied().unwrap_or(f64::NAN))
}

/// Same process setup the product needs (ADR 0001): 1 ms timers that
/// Windows 11 honors even without a visible window.
pub fn init_process() {
    #[cfg(windows)]
    // SAFETY: plain Win32 calls with constant arguments.
    unsafe {
        use windows_sys::Win32::System::Threading::{
            GetCurrentProcess, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION, PROCESS_POWER_THROTTLING_STATE,
            ProcessPowerThrottling, SetProcessInformation,
        };
        let state = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
            StateMask: 0,
        };
        SetProcessInformation(
            GetCurrentProcess(),
            ProcessPowerThrottling,
            (&raw const state).cast(),
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        );
        windows_sys::Win32::Media::timeBeginPeriod(1);
    }
    #[cfg(windows)]
    rapport_capture::windows::init_process();
}

/// Starts capture + encode on its own thread; `sink` receives each frame.
pub fn start<F>(cfg: SourceConfig, stats: Arc<Stats>, mut sink: F) -> std::thread::JoinHandle<()>
where
    F: FnMut(Produced) + Send + 'static,
{
    std::thread::spawn(move || {
        if let Err(e) = run(cfg, &stats, &mut sink) {
            eprintln!("source error: {e}");
        }
    })
}

#[cfg(windows)]
fn run<F: FnMut(Produced)>(cfg: SourceConfig, stats: &Stats, sink: &mut F) -> Result<(), Box<dyn std::error::Error>> {
    use rapport_capture::Capturer;
    use rapport_encoder::{Codec, EncoderConfig};
    let mut cap = rapport_capture::windows::DxgiCapturer::new(None)?;
    let d = cap.display().clone();
    let (w, h) = EncoderConfig::fit(d.width, d.height, cfg.max_height);
    let ecfg = EncoderConfig {
        codec: Codec::H264,
        width: w,
        height: h,
        fps: cfg.fps,
        bitrate_kbps: cfg.kbps,
        keyframe_interval_s: 60,
    };
    let mut enc = rapport_encoder::windows::create(cap.device(), (d.width, d.height), ecfg, Default::default())?;
    eprintln!("source: {}x{} -> {w}x{h} via {}", d.width, d.height, enc.name());
    let min_interval = Duration::from_secs_f64(1.0 / f64::from(cfg.fps.max(1)));
    let mut last = Instant::now() - min_interval;
    let mut id = 0u32;
    stats.force_keyframe.store(true, Ordering::Relaxed);
    loop {
        let c = match cap.capture(Duration::from_millis(20)) {
            Ok(c) => c,
            Err(_) => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        let Some(f) = c.frame.filter(|_| last.elapsed() >= min_interval) else { continue };
        last = Instant::now();
        let key = stats.force_keyframe.swap(false, Ordering::Relaxed);
        if let Some(e) = enc.encode(&f, key)? {
            stats.produced(id, e.captured_at, e.encode_time);
            sink(Produced { id, data: e.data, keyframe: e.keyframe, width: w, height: h });
            id = id.wrapping_add(1);
        }
    }
}

#[cfg(not(windows))]
fn run<F: FnMut(Produced)>(_: SourceConfig, _: &Stats, _: &mut F) -> Result<(), Box<dyn std::error::Error>> {
    Err("the live source is Windows-only".into())
}

/// Process CPU time helper for the final summary.
pub fn cpu_seconds_since(start: cpu_time::ProcessTime) -> f64 {
    start.elapsed().as_secs_f64()
}
