//! Video encoding: native hardware encoders with OpenH264 as the software
//! fallback (PROJECT_BRIEF §4). FFmpeg is deliberately not used.
//!
//! Output is H.264 Annex-B (start codes), low latency: no B-frames, one
//! output frame per input frame, keyframes only at start, on request, and
//! after a long GOP.

#[cfg(windows)]
pub mod windows;

use std::time::{Duration, Instant};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    H264,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncoderBackend {
    /// Media Foundation on Windows, VideoToolbox on macOS, VA-API on Linux.
    Hardware,
    OpenH264,
}

/// What the encoder produces. The input frame is scaled to `width` x
/// `height` (aspect ratio preserved, letterboxed if it differs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncoderConfig {
    pub codec: Codec,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_kbps: u32,
    /// Seconds between forced keyframes; keyframes are also produced on
    /// request (packet loss, new receiver).
    pub keyframe_interval_s: u32,
}

impl EncoderConfig {
    /// Output size for a `src_w` x `src_h` screen limited to `max_h` lines,
    /// preserving aspect ratio, with even dimensions (required by 4:2:0).
    pub fn fit(src_w: u32, src_h: u32, max_h: u32) -> (u32, u32) {
        if src_w == 0 || src_h == 0 {
            return (2, 2);
        }
        let h = src_h.min(max_h).max(2);
        let w = (u64::from(src_w) * u64::from(h) / u64::from(src_h)) as u32;
        (w.max(2) & !1, h & !1)
    }
}

#[derive(Debug)]
pub struct EncodedFrame {
    /// H.264 Annex-B access unit.
    pub data: Vec<u8>,
    pub keyframe: bool,
    /// Carried over from the capture so end-to-end latency can be measured.
    pub captured_at: Instant,
    /// Time spent from `encode()` being called to this output being ready.
    pub encode_time: Duration,
}

#[derive(Debug, Error)]
pub enum EncoderError {
    #[error("no encoder is available on this platform yet")]
    Unsupported,
    #[error("no hardware encoder found")]
    NoHardwareEncoder,
    #[error("OpenH264 library could not be loaded: {0}")]
    OpenH264Unavailable(String),
    #[error("encoder failed: {0}")]
    Failed(String),
}

pub trait Encoder {
    fn backend(&self) -> EncoderBackend;

    /// Human-readable encoder name for logs (e.g. "NVIDIA H.264 Encoder MFT").
    fn name(&self) -> &str;

    fn config(&self) -> &EncoderConfig;

    /// Encodes one captured frame. Usually returns the encoded frame
    /// immediately; an encoder that needs more input first returns `None`
    /// and the output comes out of a later call.
    fn encode(
        &mut self,
        frame: &rapport_capture::Frame,
        force_keyframe: bool,
    ) -> Result<Option<EncodedFrame>, EncoderError>;

    /// Changes the target bitrate without restarting the stream.
    fn set_bitrate(&mut self, kbps: u32) -> Result<(), EncoderError>;
}

/// Finds H.264 NAL units in an Annex-B buffer: returns `(nal_type, len)`.
pub fn nal_units(data: &[u8]) -> Vec<(u8, usize)> {
    let mut starts = Vec::new();
    let mut i = 0;
    while i + 3 <= data.len() {
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            starts.push(i + 3);
            i += 3;
        } else {
            i += 1;
        }
    }
    starts
        .iter()
        .enumerate()
        .map(|(k, &s)| {
            let end = starts.get(k + 1).map_or(data.len(), |&n| n - 3);
            // A 4-byte start code leaves one extra zero before the next NAL.
            let end = if end > s && data[end - 1] == 0 {
                end - 1
            } else {
                end
            };
            (data.get(s).map_or(0, |b| b & 0x1f), end.saturating_sub(s))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fit_preserves_aspect_and_evenness() {
        assert_eq!(EncoderConfig::fit(3840, 2160, 1080), (1920, 1080));
        assert_eq!(EncoderConfig::fit(3840, 2160, 1440), (2560, 1440));
        assert_eq!(EncoderConfig::fit(3840, 2160, 4000), (3840, 2160));
        assert_eq!(EncoderConfig::fit(1366, 768, 720), (1280, 720));
        let (w, h) = EncoderConfig::fit(1001, 777, 777);
        assert!(w % 2 == 0 && h % 2 == 0);
        assert_eq!(EncoderConfig::fit(0, 0, 1080), (2, 2));
    }

    #[test]
    fn finds_nal_units() {
        // SPS (7), PPS (8), IDR slice (5) with 4- and 3-byte start codes.
        let d = [
            0, 0, 0, 1, 0x67, 1, 2, 0, 0, 0, 1, 0x68, 3, 0, 0, 1, 0x65, 4, 5, 6,
        ];
        assert_eq!(nal_units(&d), vec![(7, 3), (8, 2), (5, 4)]);
        assert!(nal_units(&[1, 2, 3]).is_empty());
    }
}
