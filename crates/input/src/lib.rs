//! Keyboard and mouse injection. Keys use USB HID usage codes (page 0x07) so
//! that every platform pair works without pairwise tables (`docs/protocol.md` §8.3).

use thiserror::Error;

/// Largest normalized coordinate (`docs/protocol.md` §8.3).
pub const COORD_MAX: u32 = 65_535;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    Back,
    Forward,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseEvent {
    /// Normalized 0..=COORD_MAX relative to the display's top-left corner.
    MoveAbsolute {
        display_id: u32,
        x: u32,
        y: u32,
    },
    Button {
        button: MouseButton,
        down: bool,
    },
    /// Units of 1/120 notch.
    Wheel {
        delta_x: i32,
        delta_y: i32,
    },
}

#[derive(Debug, Error)]
pub enum InputError {
    #[error("input injection is not supported on this platform yet")]
    Unsupported,
    #[error("unknown HID usage {0:#x}")]
    UnknownKey(u32),
    #[error("platform error: {0}")]
    Platform(String),
}

pub trait InputInjector {
    fn key(&mut self, hid_usage: u32, down: bool) -> Result<(), InputError>;
    fn text(&mut self, text: &str) -> Result<(), InputError>;
    fn mouse(&mut self, event: MouseEvent) -> Result<(), InputError>;
    /// Releases every key and button this injector has pressed.
    fn release_all(&mut self) -> Result<(), InputError>;
}

pub fn create() -> Result<Box<dyn InputInjector>, InputError> {
    Err(InputError::Unsupported)
}

/// Maps a normalized coordinate to a pixel offset within `extent` pixels.
pub fn denormalize(coord: u32, extent: u32) -> u32 {
    if extent == 0 {
        return 0;
    }
    let c = u64::from(coord.min(COORD_MAX));
    let px = c * u64::from(extent - 1) / u64::from(COORD_MAX);
    // px <= extent - 1, which always fits in u32.
    u32::try_from(px).unwrap_or(extent - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_reports_unsupported() {
        assert!(matches!(create(), Err(InputError::Unsupported)));
    }

    #[test]
    fn denormalize_hits_edges() {
        assert_eq!(denormalize(0, 1920), 0);
        assert_eq!(denormalize(COORD_MAX, 1920), 1919);
        assert_eq!(denormalize(u32::MAX, 1920), 1919);
        assert_eq!(denormalize(COORD_MAX / 2, 1001), 499);
        assert_eq!(denormalize(123, 0), 0);
    }
}
