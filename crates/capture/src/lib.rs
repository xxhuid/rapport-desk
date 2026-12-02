//! Screen capture behind a platform-neutral trait (PROJECT_BRIEF §10).
//!
//! Windows uses DXGI Desktop Duplication: frames stay on the GPU as D3D11
//! textures so the encoder can consume them without a copy to system
//! memory. Other platforms return [`CaptureError::Unsupported`] until stage 5.

pub mod cursor;

#[cfg(windows)]
pub mod windows;

use std::time::{Duration, Instant};
use thiserror::Error;

pub use cursor::CursorShape;

/// A physical display as seen by the capturer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayInfo {
    /// Stable for the lifetime of the process (enumeration order, from 1).
    pub id: u32,
    /// OS name, e.g. `\\.\DISPLAY1`.
    pub name: String,
    /// Position in the virtual desktop, physical pixels.
    pub x: i32,
    pub y: i32,
    /// Physical pixels.
    pub width: u32,
    pub height: u32,
    /// 100 = no scaling, 200 = 200 %.
    pub scale_percent: u32,
    pub primary: bool,
}

/// A rectangle in display-local physical pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

/// Cursor position relative to the captured display's top-left corner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorPosition {
    pub x: i32,
    pub y: i32,
    pub visible: bool,
}

/// Result of one [`Capturer::capture`] call. Every field is optional: a
/// timeout yields all `None`, a mouse move yields only `cursor_position`.
#[derive(Debug, Default)]
pub struct Captured {
    pub frame: Option<Frame>,
    pub cursor_position: Option<CursorPosition>,
    pub cursor_shape: Option<CursorShape>,
}

/// A captured image of one display.
#[derive(Debug)]
pub struct Frame {
    pub display_id: u32,
    pub width: u32,
    pub height: u32,
    /// Regions that changed since the previous frame; empty means "unknown,
    /// assume everything changed".
    pub dirty: Vec<Rect>,
    /// OS frames merged into this one because capture was slower than the
    /// screen (0 or 1 means none were skipped).
    pub accumulated: u32,
    /// When the capturer obtained the image from the OS. Starting point for
    /// end-to-end latency measurement through encode and send.
    pub acquired_at: Instant,
    /// How long before `acquired_at` the OS composed this image, if known.
    pub present_age: Option<Duration>,
    #[cfg(windows)]
    pub(crate) inner: windows::FrameInner,
}

#[derive(Debug, Error)]
pub enum CaptureError {
    #[error("screen capture is not supported on this platform yet")]
    Unsupported,
    #[error("no display with id {0}")]
    NoSuchDisplay(u32),
    #[error("the desktop is not capturable right now (secure desktop, lock screen or UAC)")]
    DesktopUnavailable,
    #[error("platform error: {0}")]
    Platform(String),
}

pub trait Capturer {
    /// All displays currently attached to the desktop.
    fn displays(&self) -> Result<Vec<DisplayInfo>, CaptureError>;

    /// The display this capturer is bound to.
    fn display(&self) -> &DisplayInfo;

    /// Waits up to `timeout` for the screen or cursor to change.
    fn capture(&mut self, timeout: Duration) -> Result<Captured, CaptureError>;
}

/// Creates a capturer for `display_id`, or the primary display if `None`.
pub fn create(display_id: Option<u32>) -> Result<Box<dyn Capturer>, CaptureError> {
    #[cfg(windows)]
    {
        Ok(Box::new(windows::DxgiCapturer::new(display_id)?))
    }
    #[cfg(not(windows))]
    {
        let _ = display_id;
        Err(CaptureError::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(windows))]
    #[test]
    fn stub_reports_unsupported() {
        assert!(matches!(create(None), Err(CaptureError::Unsupported)));
    }

    #[test]
    fn captured_default_is_empty() {
        let c = Captured::default();
        assert!(c.frame.is_none() && c.cursor_position.is_none() && c.cursor_shape.is_none());
    }
}
