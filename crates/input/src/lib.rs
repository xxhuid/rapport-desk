//! Keyboard and mouse injection. Keys use USB HID usage codes (page 0x07) so
//! that every platform pair works without pairwise tables (`docs/protocol.md` §8.3).
//!
//! Safety rule (`docs/protocol.md` §8.3): whoever owns an injector must call
//! [`InputInjector::release_all`] when the session's heartbeat stops, the
//! channel closes or input permission is revoked, so no key stays "stuck".

pub mod keymap;

#[cfg(windows)]
pub mod windows;
#[cfg(windows)]
mod windows_clipboard;

use thiserror::Error;

/// Largest normalized coordinate (`docs/protocol.md` §8.3).
pub const COORD_MAX: u32 = 65_535;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
    /// Relative motion in device units (games / 3D).
    MoveRelative {
        dx: i32,
        dy: i32,
    },
    Button {
        button: MouseButton,
        down: bool,
    },
    /// Units of 1/120 notch (Windows WHEEL_DELTA); positive y scrolls up,
    /// positive x scrolls right.
    Wheel {
        delta_x: i32,
        delta_y: i32,
    },
}

/// Where a display sits in the virtual desktop, in physical pixels. Comes
/// from the capturer's display list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayRect {
    pub id: u32,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

/// Toggle-key state to mirror from the controller (`LockState`, §8.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LockState {
    pub caps: bool,
    pub num: bool,
    pub scroll: bool,
}

#[derive(Debug, Error)]
pub enum InputError {
    #[error("input injection is not supported on this platform yet")]
    Unsupported,
    #[error("unknown HID usage {0:#x}")]
    UnknownKey(u32),
    #[error("no display with id {0}")]
    NoSuchDisplay(u32),
    /// Windows rejected the injection with an error. Note that UIPI (an
    /// elevated window in the foreground) drops input *without* an error,
    /// so the absence of `Blocked` does not prove the input arrived.
    #[error("the system rejected injected input")]
    Blocked,
    #[error("platform error: {0}")]
    Platform(String),
}

pub trait InputInjector {
    /// Updates the display layout used for absolute mouse coordinates.
    fn set_displays(&mut self, displays: &[DisplayRect]);
    fn key(&mut self, hid_usage: u32, down: bool) -> Result<(), InputError>;
    /// Types text as Unicode characters, independent of keyboard layout and
    /// input method (the "text input mode" for Chinese etc.).
    fn text(&mut self, text: &str) -> Result<(), InputError>;
    fn mouse(&mut self, event: MouseEvent) -> Result<(), InputError>;
    /// Makes Caps / Num / Scroll Lock match the controller's state.
    fn sync_locks(&mut self, wanted: LockState) -> Result<(), InputError>;
    /// Releases every key and button this injector has pressed.
    fn release_all(&mut self) -> Result<(), InputError>;
}

pub fn create() -> Result<Box<dyn InputInjector>, InputError> {
    #[cfg(windows)]
    {
        Ok(Box::new(windows::SendInputInjector::new()))
    }
    #[cfg(not(windows))]
    {
        Err(InputError::Unsupported)
    }
}

/// A run of text that is either entirely inside the Basic Multilingual
/// Plane (one UTF-16 unit per character) or entirely outside it (emoji,
/// rare CJK; two units each). Injectors deliver the two kinds differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextSegment<'a> {
    Bmp(&'a str),
    Supplementary(&'a str),
}

/// Splits text into maximal BMP / supplementary runs, preserving order.
pub fn split_supplementary(text: &str) -> Vec<TextSegment<'_>> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut current: Option<bool> = None;
    for (i, ch) in text.char_indices() {
        let supp = u32::from(ch) > 0xFFFF;
        if current.is_some_and(|c| c != supp) {
            out.push(segment(&text[start..i], current == Some(true)));
            start = i;
        }
        current = Some(supp);
    }
    if start < text.len() {
        out.push(segment(&text[start..], current == Some(true)));
    }
    out
}

fn segment(s: &str, supp: bool) -> TextSegment<'_> {
    if supp {
        TextSegment::Supplementary(s)
    } else {
        TextSegment::Bmp(s)
    }
}

/// Maps a normalized coordinate to a pixel offset within `extent` pixels.
pub fn denormalize(coord: u32, extent: u32) -> u32 {
    if extent == 0 {
        return 0;
    }
    let c = u64::from(coord.min(COORD_MAX));
    // Round to nearest so both edges and the middle land exactly.
    let px = (c * u64::from(extent - 1) + u64::from(COORD_MAX) / 2) / u64::from(COORD_MAX);
    u32::try_from(px).unwrap_or(extent - 1)
}

/// Inverse of [`denormalize`], used by the controller side.
pub fn normalize(px: u32, extent: u32) -> u32 {
    if extent <= 1 {
        return 0;
    }
    let p = u64::from(px.min(extent - 1));
    let n = (p * u64::from(COORD_MAX) + u64::from(extent - 1) / 2) / u64::from(extent - 1);
    u32::try_from(n).unwrap_or(COORD_MAX)
}

/// Resolves a display-local normalized position to a virtual-desktop pixel.
pub fn to_desktop_pixel(
    displays: &[DisplayRect],
    display_id: u32,
    x: u32,
    y: u32,
) -> Result<(i32, i32), InputError> {
    let d = displays
        .iter()
        .find(|d| d.id == display_id)
        .ok_or(InputError::NoSuchDisplay(display_id))?;
    let px = i64::from(d.x) + i64::from(denormalize(x, d.width));
    let py = i64::from(d.y) + i64::from(denormalize(y, d.height));
    Ok((
        i32::try_from(px).map_err(|_| InputError::Platform("x out of range".into()))?,
        i32::try_from(py).map_err(|_| InputError::Platform("y out of range".into()))?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(windows))]
    #[test]
    fn stub_reports_unsupported() {
        assert!(matches!(create(), Err(InputError::Unsupported)));
    }

    #[test]
    fn splits_bmp_and_supplementary_runs() {
        use TextSegment::{Bmp, Supplementary as Supp};
        assert_eq!(split_supplementary(""), vec![]);
        assert_eq!(split_supplementary("你好 abc"), vec![Bmp("你好 abc")]);
        assert_eq!(split_supplementary("🙂"), vec![Supp("🙂")]);
        assert_eq!(
            split_supplementary("hi 🙂🙂 你好 𠀀!"),
            vec![
                Bmp("hi "),
                Supp("🙂🙂"),
                Bmp(" 你好 "),
                Supp("𠀀"),
                Bmp("!")
            ]
        );
        // Order and content are preserved exactly.
        let t = "a🙂b😀c";
        let joined: String = split_supplementary(t)
            .iter()
            .map(|s| match s {
                Bmp(x) | Supp(x) => *x,
            })
            .collect();
        assert_eq!(joined, t);
    }

    #[test]
    fn denormalize_hits_edges() {
        assert_eq!(denormalize(0, 1920), 0);
        assert_eq!(denormalize(COORD_MAX, 1920), 1919);
        assert_eq!(denormalize(u32::MAX, 1920), 1919);
        assert_eq!(denormalize(COORD_MAX / 2, 1001), 500);
        assert_eq!(denormalize(123, 0), 0);
    }

    #[test]
    fn normalize_round_trips_every_pixel() {
        for extent in [1u32, 2, 1080, 1440, 2160, 3840, 7680] {
            for px in 0..extent {
                assert_eq!(
                    denormalize(normalize(px, extent), extent),
                    px,
                    "extent {extent} px {px}"
                );
            }
        }
    }

    #[test]
    fn desktop_pixel_on_second_display() {
        let displays = [
            DisplayRect {
                id: 1,
                x: 0,
                y: 0,
                width: 3840,
                height: 2160,
            },
            DisplayRect {
                id: 2,
                x: -1920,
                y: 300,
                width: 1920,
                height: 1080,
            },
        ];
        assert_eq!(to_desktop_pixel(&displays, 2, 0, 0).unwrap(), (-1920, 300));
        assert_eq!(
            to_desktop_pixel(&displays, 2, COORD_MAX, COORD_MAX).unwrap(),
            (-1, 1379)
        );
        assert_eq!(
            to_desktop_pixel(&displays, 1, COORD_MAX, 0).unwrap(),
            (3839, 0)
        );
        assert!(matches!(
            to_desktop_pixel(&displays, 9, 0, 0),
            Err(InputError::NoSuchDisplay(9))
        ));
    }
}
