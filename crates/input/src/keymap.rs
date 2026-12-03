//! USB HID keyboard usages (page 0x07, as sent on the wire, `docs/protocol.md`
//! §8.3) → PC "Set 1" scancodes, which Windows `SendInput` takes directly
//! and which also underlie Linux evdev codes.
//!
//! Source: Microsoft "Keyboard Scan Code Specification", HID → PS/2 Set 1
//! translation table. Consumer-page keys (media, browser) are not on page
//! 0x07 and are out of scope here.

/// A Set 1 make code. `extended` means it is sent with the `E0` prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PcScan {
    pub code: u8,
    pub extended: bool,
}

const fn s(code: u8) -> Option<PcScan> {
    Some(PcScan {
        code,
        extended: false,
    })
}
const fn e(code: u8) -> Option<PcScan> {
    Some(PcScan {
        code,
        extended: true,
    })
}

/// HID usages that need special handling instead of a plain scancode.
pub mod special {
    /// Pause/Break: the `E1 1D 45` sequence cannot be expressed as one
    /// scancode; injectors use the platform's virtual key instead.
    pub const PAUSE: u32 = 0x48;
}

/// Maps a HID keyboard usage to its Set 1 scancode.
pub fn hid_to_pc(usage: u32) -> Option<PcScan> {
    match usage {
        // Letters a..z
        0x04 => s(0x1E),
        0x05 => s(0x30),
        0x06 => s(0x2E),
        0x07 => s(0x20),
        0x08 => s(0x12),
        0x09 => s(0x21),
        0x0A => s(0x22),
        0x0B => s(0x23),
        0x0C => s(0x17),
        0x0D => s(0x24),
        0x0E => s(0x25),
        0x0F => s(0x26),
        0x10 => s(0x32),
        0x11 => s(0x31),
        0x12 => s(0x18),
        0x13 => s(0x19),
        0x14 => s(0x10),
        0x15 => s(0x13),
        0x16 => s(0x1F),
        0x17 => s(0x14),
        0x18 => s(0x16),
        0x19 => s(0x2F),
        0x1A => s(0x11),
        0x1B => s(0x2D),
        0x1C => s(0x15),
        0x1D => s(0x2C),
        // 1..9, 0
        0x1E..=0x26 => s(0x02 + (usage - 0x1E) as u8),
        0x27 => s(0x0B),
        0x28 => s(0x1C), // Enter
        0x29 => s(0x01), // Escape
        0x2A => s(0x0E), // Backspace
        0x2B => s(0x0F), // Tab
        0x2C => s(0x39), // Space
        0x2D => s(0x0C), // - _
        0x2E => s(0x0D), // = +
        0x2F => s(0x1A), // [ {
        0x30 => s(0x1B), // ] }
        0x31 => s(0x2B), // \ |
        0x32 => s(0x2B), // Non-US # ~ (same position as \ on ISO boards)
        0x33 => s(0x27), // ; :
        0x34 => s(0x28), // ' "
        0x35 => s(0x29), // ` ~
        0x36 => s(0x33), // , <
        0x37 => s(0x34), // . >
        0x38 => s(0x35), // / ?
        0x39 => s(0x3A), // Caps Lock
        // F1..F10, F11, F12
        0x3A..=0x43 => s(0x3B + (usage - 0x3A) as u8),
        0x44 => s(0x57),
        0x45 => s(0x58),
        0x46 => e(0x37), // Print Screen
        0x47 => s(0x46), // Scroll Lock
        0x48 => None,    // Pause: see `special::PAUSE`
        0x49 => e(0x52), // Insert
        0x4A => e(0x47), // Home
        0x4B => e(0x49), // Page Up
        0x4C => e(0x53), // Delete
        0x4D => e(0x4F), // End
        0x4E => e(0x51), // Page Down
        0x4F => e(0x4D), // Right
        0x50 => e(0x4B), // Left
        0x51 => e(0x50), // Down
        0x52 => e(0x48), // Up
        0x53 => s(0x45), // Num Lock
        0x54 => e(0x35), // Keypad /
        0x55 => s(0x37), // Keypad *
        0x56 => s(0x4A), // Keypad -
        0x57 => s(0x4E), // Keypad +
        0x58 => e(0x1C), // Keypad Enter
        0x59 => s(0x4F), // Keypad 1
        0x5A => s(0x50),
        0x5B => s(0x51),
        0x5C => s(0x4B),
        0x5D => s(0x4C),
        0x5E => s(0x4D),
        0x5F => s(0x47),
        0x60 => s(0x48),
        0x61 => s(0x49), // Keypad 9
        0x62 => s(0x52), // Keypad 0
        0x63 => s(0x53), // Keypad .
        0x64 => s(0x56), // Non-US \ | (ISO key left of Z)
        0x65 => e(0x5D), // Application / Menu
        0x66 => e(0x5E), // Power
        0x67 => s(0x59), // Keypad =
        // F13..F23, F24
        0x68..=0x72 => s(0x64 + (usage - 0x68) as u8),
        0x73 => s(0x76),
        0x87 => s(0x73), // International1: Ro (JIS)
        0x88 => s(0x70), // International2: Katakana/Hiragana
        0x89 => s(0x7D), // International3: Yen
        0x8A => s(0x79), // International4: Henkan
        0x8B => s(0x7B), // International5: Muhenkan
        0x90 => s(0xF2), // LANG1: Hangul / English
        0x91 => s(0xF1), // LANG2: Hanja
        0xE0 => s(0x1D), // Left Ctrl
        0xE1 => s(0x2A), // Left Shift
        0xE2 => s(0x38), // Left Alt
        0xE3 => e(0x5B), // Left GUI (Windows / Command)
        0xE4 => e(0x1D), // Right Ctrl
        0xE5 => s(0x36), // Right Shift
        0xE6 => e(0x38), // Right Alt (AltGr)
        0xE7 => e(0x5C), // Right GUI
        _ => None,
    }
}

/// Inverse of [`hid_to_pc`]: a Set 1 scancode (as reported by the OS for a
/// key event, with its E0 "extended" flag) back to the HID usage. Pause and
/// Num Lock share scancode 0x45 on Windows and must be told apart by the
/// caller (virtual key), see [`special::PAUSE`].
pub fn pc_to_hid(code: u8, extended: bool) -> Option<u32> {
    let want = PcScan { code, extended };
    (0..=0xFFu32).find(|u| hid_to_pc(*u) == Some(want))
}

/// HID usages of the modifier keys (Ctrl, Shift, Alt, GUI; left and right).
pub fn is_modifier(usage: u32) -> bool {
    (0xE0..=0xE7).contains(&usage)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spot_checks_against_the_spec() {
        assert_eq!(hid_to_pc(0x04), s(0x1E)); // a
        assert_eq!(hid_to_pc(0x1D), s(0x2C)); // z
        assert_eq!(hid_to_pc(0x1E), s(0x02)); // 1
        assert_eq!(hid_to_pc(0x26), s(0x0A)); // 9
        assert_eq!(hid_to_pc(0x27), s(0x0B)); // 0
        assert_eq!(hid_to_pc(0x3A), s(0x3B)); // F1
        assert_eq!(hid_to_pc(0x43), s(0x44)); // F10
        assert_eq!(hid_to_pc(0x45), s(0x58)); // F12
        assert_eq!(hid_to_pc(0x68), s(0x64)); // F13
        assert_eq!(hid_to_pc(0x72), s(0x6E)); // F23
        assert_eq!(hid_to_pc(0x73), s(0x76)); // F24
        assert_eq!(hid_to_pc(0x52), e(0x48)); // Up
        assert_eq!(hid_to_pc(0x58), e(0x1C)); // Keypad Enter
        assert_eq!(hid_to_pc(0xE6), e(0x38)); // AltGr
    }

    #[test]
    fn every_letter_digit_and_modifier_is_mapped() {
        for u in (0x04..=0x27).chain(0xE0..=0xE7).chain(0x28..=0x45) {
            assert!(hid_to_pc(u).is_some(), "usage {u:#x} unmapped");
        }
        assert!(hid_to_pc(special::PAUSE).is_none());
        assert!(hid_to_pc(0x00).is_none());
        assert!(hid_to_pc(0xFFFF).is_none());
    }

    #[test]
    fn no_two_keys_share_a_scancode() {
        // Except the documented ISO alias (0x31 and 0x32).
        let mut seen = std::collections::HashMap::new();
        for u in 0..=0xFFu32 {
            if let Some(p) = hid_to_pc(u)
                && let Some(prev) = seen.insert(p, u)
            {
                assert!(
                    (prev, u) == (0x31, 0x32),
                    "{prev:#x} and {u:#x} both map to {p:?}"
                );
            }
        }
    }

    #[test]
    fn pc_to_hid_inverts_the_table() {
        for u in 0..=0xFFu32 {
            if let Some(p) = hid_to_pc(u) {
                let back = pc_to_hid(p.code, p.extended).unwrap();
                // The ISO alias maps back to the US backslash key.
                assert!(
                    back == u || (u, back) == (0x32, 0x31),
                    "{u:#x} -> {p:?} -> {back:#x}"
                );
            }
        }
        assert_eq!(pc_to_hid(0x1E, false), Some(0x04)); // a
        assert_eq!(pc_to_hid(0x1D, true), Some(0xE4)); // Right Ctrl
        assert_eq!(pc_to_hid(0x00, false), None);
    }

    #[test]
    fn modifiers() {
        assert!(is_modifier(0xE1) && !is_modifier(0x04));
    }
}
