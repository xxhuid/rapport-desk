//! Screen capture behind a platform-neutral trait (PROJECT_BRIEF §10).
//! Windows: DXGI Desktop Duplication (stage 1). Other platforms: stage 5.

use thiserror::Error;

/// A physical display as seen by the capturer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayInfo {
    pub id: u32,
    pub name: String,
    /// Position in the virtual desktop, physical pixels.
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub scale_percent: u32,
    pub primary: bool,
}

/// A captured frame. The pixel handle is platform specific (a GPU texture on
/// Windows) and is filled in during stage 1.
#[derive(Debug)]
pub struct Frame {
    pub display_id: u32,
    pub width: u32,
    pub height: u32,
    pub captured_at_ms: u64,
}

#[derive(Debug, Error)]
pub enum CaptureError {
    #[error("screen capture is not supported on this platform yet")]
    Unsupported,
    #[error("the desktop is not capturable right now (secure desktop or lock screen)")]
    DesktopUnavailable,
    #[error("platform error: {0}")]
    Platform(String),
}

pub trait Capturer {
    fn displays(&self) -> Result<Vec<DisplayInfo>, CaptureError>;
    /// Returns `Ok(None)` when the screen has not changed since the last frame.
    fn next_frame(&mut self) -> Result<Option<Frame>, CaptureError>;
}

/// Creates the capturer for the current platform.
pub fn create() -> Result<Box<dyn Capturer>, CaptureError> {
    // Stage 1 adds the Windows implementation behind cfg(target_os = "windows").
    Err(CaptureError::Unsupported)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_reports_unsupported() {
        assert!(matches!(create(), Err(CaptureError::Unsupported)));
    }
}
