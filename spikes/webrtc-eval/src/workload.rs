//! Synthetic H.264 workload and measurement shared by both prototypes.
//!
//! Frames are Annex-B with one NAL unit whose payload contains no zero bytes
//! (so no accidental start codes) and starts with the frame index as 10
//! ASCII digits. The receiver parses the index back out and looks up the
//! send instant, which works because both peers live in one process.

use rand::Rng;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The encoder targets this fraction of the bandwidth estimate.
pub const ENCODER_HEADROOM: f64 = 0.85;

#[derive(Debug, Clone, Copy)]
pub struct Workload {
    pub fps: u32,
    pub max_bitrate_bps: u64,
    pub initial_bitrate_bps: u64,
    pub duration: Duration,
    /// The path changes to this one at this time; before that the picture
    /// hardly moves and needs only `still_bps`.
    pub change: Option<(Duration, crate::netem::Impairment)>,
    pub still_bps: u64,
}

/// Builds one frame of roughly `target_bps / fps` bits (keyframes 8x).
pub fn make_frame(index: u64, keyframe: bool, target_bps: u64, fps: u32) -> Vec<u8> {
    let mut rng = rand::rng();
    let avg = (target_bps / 8 / u64::from(fps)).max(200) as f64;
    let size = if keyframe {
        (avg * 8.0).min(250_000.0)
    } else {
        avg * rng.random_range(0.6..1.4)
    } as usize;
    let mut f = Vec::with_capacity(size + 16);
    f.extend_from_slice(&[0, 0, 0, 1]);
    f.push(if keyframe { 0x65 } else { 0x41 });
    f.extend_from_slice(format!("{index:010}").as_bytes());
    while f.len() < size {
        f.push(rng.random_range(1..=255u8));
    }
    f
}

/// Extracts the frame index from a frame or from the first RTP fragment of it.
/// `nal` must start at the NAL header byte.
pub fn parse_index(nal: &[u8]) -> Option<u64> {
    let digits = nal.get(1..11)?;
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// Strips Annex-B start codes and returns the first NAL unit.
pub fn first_nal(frame: &[u8]) -> &[u8] {
    let mut i = 0;
    while i + 3 <= frame.len() {
        if frame[i] == 0 && frame[i + 1] == 0 && frame[i + 2] == 1 {
            return &frame[i + 3..];
        }
        i += 1;
    }
    frame
}

#[derive(Default)]
pub struct Recorder {
    pub sent_at: HashMap<u64, Instant>,
    pub frames_sent: u64,
    pub bytes_sent: u64,
    pub latencies_ms: Vec<f64>,
    pub latency_by_index: Vec<(u64, f64)>,
    pub arrived_at: HashMap<u64, Instant>,
    pub frames_received: u64,
    pub frames_incomplete: u64,
    pub bytes_received: u64,
    pub first_rx: Option<Instant>,
    pub last_rx: Option<Instant>,
    pub ping_rtt_ms: Vec<f64>,
    pub unreliable_sent: u64,
    pub unreliable_received: u64,
    pub bwe_samples_bps: Vec<(f64, f64)>,
    pub connect_ms: Option<f64>,
    pub fingerprint_ok: [Option<bool>; 2],
    pub keyframe_requests: u64,
    pub errors: Vec<String>,
}

pub type Shared = Arc<Mutex<Recorder>>;

impl Recorder {
    pub fn on_frame_received(&mut self, index: u64, bytes: usize, complete: bool) {
        let now = Instant::now();
        if !complete {
            self.frames_incomplete += 1;
            return;
        }
        if let Some(t) = self.sent_at.get(&index) {
            let ms = (now - *t).as_secs_f64() * 1000.0;
            self.latencies_ms.push(ms);
            self.latency_by_index.push((index, ms));
            self.arrived_at.entry(index).or_insert(now);
        }
        self.frames_received += 1;
        self.bytes_received += bytes as u64;
        self.first_rx.get_or_insert(now);
        self.last_rx = Some(now);
    }
}

pub fn percentile(v: &[f64], p: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    let idx = ((p / 100.0) * (s.len() - 1) as f64).round() as usize;
    s[idx.min(s.len() - 1)]
}

/// Encodes a ping: 8-byte sequence + 16 bytes of padding without zeros.
pub fn ping_payload(seq: u64) -> Vec<u8> {
    let mut v = seq.to_be_bytes().to_vec();
    v.extend_from_slice(&[0x55; 16]);
    v
}

pub fn ping_seq(data: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(data.get(..8)?.try_into().ok()?))
}

impl Recorder {
    /// Latency until a frame can be *displayed*: an H.264 P-frame needs every
    /// earlier frame, so frame n is usable only once frames 0..=n have all
    /// arrived. Frames that never arrive are skipped (a real receiver would
    /// request a keyframe). Applied identically to both libraries.
    pub fn displayable_latencies_ms(&self) -> Vec<f64> {
        let mut idx: Vec<u64> = self.arrived_at.keys().copied().collect();
        idx.sort_unstable();
        let mut ready: Option<Instant> = None;
        let mut out = Vec::with_capacity(idx.len());
        for i in idx {
            let a = self.arrived_at[&i];
            let r = ready.map_or(a, |r| r.max(a));
            ready = Some(r);
            if let Some(s) = self.sent_at.get(&i) {
                out.push((r - *s).as_secs_f64() * 1000.0);
            }
        }
        out
    }
}
