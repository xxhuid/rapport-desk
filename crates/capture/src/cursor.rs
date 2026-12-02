//! Cursor shapes, converted to straight RGBA for the `CursorShape` message
//! (`docs/protocol.md` §8.2). Pure functions so they are testable everywhere.

/// Largest cursor the protocol carries (`docs/protocol.md` §11).
pub const MAX_CURSOR_SIZE: u32 = 256;

#[derive(Clone, PartialEq, Eq)]
pub struct CursorShape {
    pub width: u32,
    pub height: u32,
    pub hotspot_x: u32,
    pub hotspot_y: u32,
    /// `width * height * 4` bytes, straight (non-premultiplied) RGBA.
    pub rgba: Vec<u8>,
}

impl std::fmt::Debug for CursorShape {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CursorShape")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("hotspot", &(self.hotspot_x, self.hotspot_y))
            .finish_non_exhaustive()
    }
}

/// Converts a 32-bit BGRA color cursor (alpha is meaningful).
pub fn from_color_bgra(
    width: u32,
    height: u32,
    pitch: usize,
    data: &[u8],
    hotspot: (u32, u32),
) -> Option<CursorShape> {
    let mut rgba = Vec::with_capacity((width * height * 4) as usize);
    for y in 0..height as usize {
        let row = data.get(y * pitch..y * pitch + width as usize * 4)?;
        for px in row.as_chunks::<4>().0 {
            rgba.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
        }
    }
    finish(width, height, hotspot, rgba)
}

/// Converts a masked-color cursor: BGRA where the alpha byte is a mask.
/// Mask 0 = opaque color; mask 0xFF = XOR with the screen, which RGBA cannot
/// express — those pixels become transparent unless black (then invisible
/// anyway) or are shown as opaque color to keep e.g. text carets visible.
pub fn from_masked_color_bgra(
    width: u32,
    height: u32,
    pitch: usize,
    data: &[u8],
    hotspot: (u32, u32),
) -> Option<CursorShape> {
    let mut rgba = Vec::with_capacity((width * height * 4) as usize);
    for y in 0..height as usize {
        let row = data.get(y * pitch..y * pitch + width as usize * 4)?;
        for px in row.as_chunks::<4>().0 {
            let (b, g, r, mask) = (px[0], px[1], px[2], px[3]);
            if mask == 0 {
                rgba.extend_from_slice(&[r, g, b, 0xFF]);
            } else if r == 0 && g == 0 && b == 0 {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            } else {
                rgba.extend_from_slice(&[r, g, b, 0xFF]);
            }
        }
    }
    finish(width, height, hotspot, rgba)
}

/// Converts a monochrome cursor: 1 bpp, an AND mask on top of an XOR mask,
/// so `height` here is twice the visible height.
///
/// | AND | XOR | result |
/// |---|---|---|
/// | 0 | 0 | black |
/// | 0 | 1 | white |
/// | 1 | 0 | transparent |
/// | 1 | 1 | invert screen → drawn as black so it stays visible |
pub fn from_monochrome(
    width: u32,
    double_height: u32,
    pitch: usize,
    data: &[u8],
    hotspot: (u32, u32),
) -> Option<CursorShape> {
    let height = double_height / 2;
    let bit = |row: usize, x: u32| -> Option<bool> {
        let byte = *data.get(row * pitch + (x / 8) as usize)?;
        Some(byte & (0x80 >> (x % 8)) != 0)
    };
    let mut rgba = Vec::with_capacity((width * height * 4) as usize);
    for y in 0..height as usize {
        for x in 0..width {
            let and = bit(y, x)?;
            let xor = bit(y + height as usize, x)?;
            let px = match (and, xor) {
                (false, false) => [0, 0, 0, 0xFF],
                (false, true) => [0xFF, 0xFF, 0xFF, 0xFF],
                (true, false) => [0, 0, 0, 0],
                (true, true) => [0, 0, 0, 0xFF],
            };
            rgba.extend_from_slice(&px);
        }
    }
    finish(width, height, hotspot, rgba)
}

fn finish(width: u32, height: u32, hotspot: (u32, u32), rgba: Vec<u8>) -> Option<CursorShape> {
    if width == 0 || height == 0 || width > MAX_CURSOR_SIZE || height > MAX_CURSOR_SIZE {
        return None;
    }
    Some(CursorShape {
        width,
        height,
        hotspot_x: hotspot.0.min(width - 1),
        hotspot_y: hotspot.1.min(height - 1),
        rgba,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_swaps_channels_and_respects_pitch() {
        // 2x1 image, pitch 12 (4 bytes padding).
        let data = [1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0];
        let c = from_color_bgra(2, 1, 12, &data, (0, 0)).unwrap();
        assert_eq!(c.rgba, vec![3, 2, 1, 4, 7, 6, 5, 8]);
    }

    #[test]
    fn monochrome_truth_table() {
        // 4x1 visible; AND row then XOR row, pitch 1.
        // AND = 0b0011_0000, XOR = 0b0101_0000 -> black, white, transparent, inverted.
        let data = [0b0011_0000, 0b0101_0000];
        let c = from_monochrome(4, 2, 1, &data, (9, 9)).unwrap();
        assert_eq!(
            c.rgba,
            vec![0, 0, 0, 255, 255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 255]
        );
        assert_eq!((c.hotspot_x, c.hotspot_y), (3, 0));
    }

    #[test]
    fn masked_color() {
        let data = [10, 20, 30, 0, 0, 0, 0, 0xFF, 10, 20, 30, 0xFF];
        let c = from_masked_color_bgra(3, 1, 12, &data, (0, 0)).unwrap();
        assert_eq!(c.rgba, vec![30, 20, 10, 255, 0, 0, 0, 0, 30, 20, 10, 255]);
    }

    #[test]
    fn rejects_truncated_or_oversized() {
        assert!(from_color_bgra(2, 2, 8, &[0; 8], (0, 0)).is_none());
        assert!(from_color_bgra(300, 1, 1200, &[0; 1200], (0, 0)).is_none());
        assert!(from_color_bgra(0, 0, 0, &[], (0, 0)).is_none());
    }
}
