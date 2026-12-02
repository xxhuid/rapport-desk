//! Video encoding: native hardware encoders with OpenH264 as the software
//! fallback (PROJECT_BRIEF §4). FFmpeg is deliberately not used.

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncoderConfig {
    pub codec: Codec,
    pub width: u32,
    pub height: u32,
    pub max_fps: u32,
    pub bitrate_kbps: u32,
}

#[derive(Debug)]
pub struct EncodedFrame {
    pub data: Vec<u8>,
    pub keyframe: bool,
    pub captured_at_ms: u64,
}

#[derive(Debug, Error)]
pub enum EncoderError {
    #[error("no encoder is available on this platform yet")]
    Unsupported,
    #[error("encoder failed: {0}")]
    Failed(String),
}

pub trait Encoder {
    fn backend(&self) -> EncoderBackend;
    fn set_bitrate(&mut self, kbps: u32) -> Result<(), EncoderError>;
    fn request_keyframe(&mut self);
}

/// Creates the best available encoder, falling back to OpenH264.
pub fn create(_config: &EncoderConfig) -> Result<Box<dyn Encoder>, EncoderError> {
    Err(EncoderError::Unsupported)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_reports_unsupported() {
        let cfg = EncoderConfig {
            codec: Codec::H264,
            width: 1920,
            height: 1080,
            max_fps: 60,
            bitrate_kbps: 8000,
        };
        assert!(matches!(create(&cfg), Err(EncoderError::Unsupported)));
    }
}
