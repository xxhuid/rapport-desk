//! Cursor shape de-duplication (`docs/protocol.md` §8.2, §8.4).
//!
//! Windows reports the cursor shape again with nearly every movement (T1-1),
//! so the agent sends each distinct shape once with an id and afterwards
//! only `CursorPosition.shape_id`. Ids are content hashes, so the same shape
//! keeps its id for the whole session.

use rapport_protocol::v1::CursorShape;
use std::collections::{HashMap, HashSet};

/// Shapes the controller has already been sent (agent side).
#[derive(Debug, Default)]
pub struct ShapeSender {
    sent: HashSet<u32>,
    current: u32,
}

/// 32-bit FNV-1a over size, hotspot and pixels.
pub fn shape_id(width: u32, height: u32, hotspot: (u32, u32), rgba: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    let mut eat = |b: u8| {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    };
    for v in [width, height, hotspot.0, hotspot.1] {
        v.to_le_bytes().into_iter().for_each(&mut eat);
    }
    rgba.iter().copied().for_each(eat);
    // 0 means "no shape" in CursorPosition.
    h.max(1)
}

impl ShapeSender {
    /// Records a shape change; returns the message to send if this shape
    /// was not sent before.
    pub fn update(
        &mut self,
        width: u32,
        height: u32,
        hotspot: (u32, u32),
        rgba: Vec<u8>,
    ) -> Option<CursorShape> {
        let id = shape_id(width, height, hotspot, &rgba);
        self.current = id;
        if !self.sent.insert(id) {
            return None;
        }
        Some(CursorShape {
            shape_id: id,
            width,
            height,
            hotspot_x: hotspot.0,
            hotspot_y: hotspot.1,
            rgba,
        })
    }

    /// Id to put into `CursorPosition` (0 before any shape was seen).
    pub fn current(&self) -> u32 {
        self.current
    }

    /// After a reconnect the controller has no shapes cached.
    pub fn reset(&mut self) {
        self.sent.clear();
    }
}

/// Shapes received from the agent (controller side).
#[derive(Debug, Default)]
pub struct ShapeCache {
    shapes: HashMap<u32, CursorShape>,
}

/// Matches the protocol limit (`docs/protocol.md` §11).
const MAX_SIZE: u32 = 256;
const MAX_SHAPES: usize = 256;

impl ShapeCache {
    /// Stores a shape; malformed shapes (wrong size) are ignored.
    pub fn insert(&mut self, s: CursorShape) -> bool {
        let ok = s.width > 0
            && s.height > 0
            && s.width <= MAX_SIZE
            && s.height <= MAX_SIZE
            && s.rgba.len() == (s.width * s.height * 4) as usize;
        if !ok {
            return false;
        }
        if self.shapes.len() >= MAX_SHAPES {
            self.shapes.clear();
        }
        self.shapes.insert(s.shape_id, s);
        true
    }

    pub fn get(&self, id: u32) -> Option<&CursorShape> {
        self.shapes.get(&id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_shape_is_sent_once() {
        let mut s = ShapeSender::default();
        let px = vec![1u8; 4 * 4 * 4];
        let first = s.update(4, 4, (0, 0), px.clone()).unwrap();
        assert_eq!(s.current(), first.shape_id);
        assert!(s.update(4, 4, (0, 0), px.clone()).is_none());
        // A different hotspot is a different shape.
        assert!(s.update(4, 4, (1, 1), px.clone()).is_some());
        // Back to the first: no resend, but `current` follows.
        assert!(s.update(4, 4, (0, 0), px.clone()).is_none());
        assert_eq!(s.current(), first.shape_id);
        s.reset();
        assert!(s.update(4, 4, (0, 0), px).is_some());
    }

    #[test]
    fn cache_rejects_inconsistent_shapes() {
        let mut c = ShapeCache::default();
        let good = CursorShape {
            shape_id: 7,
            width: 2,
            height: 2,
            hotspot_x: 0,
            hotspot_y: 0,
            rgba: vec![0; 16],
        };
        assert!(c.insert(good));
        assert!(c.get(7).is_some());
        let short = CursorShape {
            shape_id: 8,
            width: 2,
            height: 2,
            hotspot_x: 0,
            hotspot_y: 0,
            rgba: vec![0; 15],
        };
        assert!(!c.insert(short));
        let huge = CursorShape {
            shape_id: 9,
            width: 300,
            height: 1,
            hotspot_x: 0,
            hotspot_y: 0,
            rgba: vec![0; 1200],
        };
        assert!(!c.insert(huge));
    }

    #[test]
    fn ids_are_never_zero() {
        assert_ne!(shape_id(0, 0, (0, 0), &[]), 0);
    }
}
