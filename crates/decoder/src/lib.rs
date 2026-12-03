//! Controller-side video: H.264 decode and native display (ADR 0002).
//!
//! Decoded frames stay on the GPU and go straight to a swapchain on a native
//! window; the Tauri WebView only draws the UI around/over it. Windows uses
//! Media Foundation (DXVA hardware decoding) and D3D11. macOS / Linux come
//! in stage 5 and return [`DecoderError::Unsupported`] until then.

#[cfg(windows)]
pub mod windows;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum DecoderError {
    #[error("video decoding is not supported on this platform yet")]
    Unsupported,
    #[error("no H.264 decoder available: {0}")]
    NoDecoder(String),
    /// The bitstream could not be decoded (e.g. a lost reference frame);
    /// the caller should request a keyframe.
    #[error("decode failed: {0}")]
    Decode(String),
    #[error("display failed: {0}")]
    Present(String),
}

/// A rectangle in pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Largest rectangle with the video's aspect ratio centred in the window.
/// Used for letterboxing and for mapping mouse positions back to the remote
/// screen (`docs/protocol.md` §8.3).
pub fn fit(video: (u32, u32), window: (u32, u32)) -> Rect {
    let (vw, vh) = (u64::from(video.0.max(1)), u64::from(video.1.max(1)));
    let (ww, wh) = (u64::from(window.0), u64::from(window.1));
    let (w, h) = if ww * vh <= wh * vw {
        (ww, ww * vh / vw)
    } else {
        (wh * vw / vh, wh)
    };
    let (w, h) = (w as u32, h as u32);
    Rect {
        x: (window.0 - w) / 2,
        y: (window.1 - h) / 2,
        width: w,
        height: h,
    }
}

/// Maps a window pixel to normalized remote coordinates (0..=65535), or
/// `None` if the point is in the letterbox bars.
pub fn window_to_normalized(
    video: (u32, u32),
    window: (u32, u32),
    px: u32,
    py: u32,
) -> Option<(u32, u32)> {
    let r = fit(video, window);
    if r.width == 0
        || r.height == 0
        || px < r.x
        || py < r.y
        || px >= r.x + r.width
        || py >= r.y + r.height
    {
        return None;
    }
    let n = |off: u32, extent: u32| -> u32 {
        if extent <= 1 {
            return 0;
        }
        let v = (u64::from(off) * 65_535 + u64::from(extent - 1) / 2) / u64::from(extent - 1);
        u32::try_from(v).unwrap_or(65_535)
    };
    Some((n(px - r.x, r.width), n(py - r.y, r.height)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fit_letterboxes_and_pillarboxes() {
        assert_eq!(
            fit((1920, 1080), (1920, 1080)),
            Rect {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080
            }
        );
        // Taller window: bars top and bottom.
        assert_eq!(
            fit((1920, 1080), (1600, 1200)),
            Rect {
                x: 0,
                y: 150,
                width: 1600,
                height: 900
            }
        );
        // Wider window: bars left and right.
        assert_eq!(
            fit((1600, 1200), (1920, 1080)),
            Rect {
                x: 240,
                y: 0,
                width: 1440,
                height: 1080
            }
        );
        assert_eq!(fit((0, 0), (100, 100)).width, 100);
    }

    #[test]
    fn maps_window_points_to_remote() {
        let (v, w) = ((1920, 1080), (1600, 1200)); // video at y 150..1050
        assert_eq!(window_to_normalized(v, w, 0, 150), Some((0, 0)));
        assert_eq!(
            window_to_normalized(v, w, 1599, 1049),
            Some((65_535, 65_535))
        );
        assert_eq!(window_to_normalized(v, w, 800, 100), None); // top bar
        assert_eq!(window_to_normalized(v, w, 800, 1100), None); // bottom bar
        let (x, y) = window_to_normalized(v, w, 800, 600).unwrap();
        // 800/1599 and 450/899 of 65535 = 32 788 and 32 803.
        assert!((32_700..=32_850).contains(&x) && (32_700..=32_850).contains(&y));
    }
}
