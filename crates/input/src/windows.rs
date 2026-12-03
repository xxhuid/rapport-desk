//! Windows input injection with `SendInput`.
//!
//! * Keys are injected as **scancodes** (`KEYEVENTF_SCANCODE`), i.e. physical
//!   positions: the active keyboard layout on this machine decides which
//!   character results, exactly like a local keyboard.
//! * Text mode posts `WM_CHAR` to the focused control, bypassing layout and
//!   IME (Unicode key events were garbled by Microsoft Pinyin; see `text`).
//! * Absolute moves target the virtual desktop (`MOUSEEVENTF_VIRTUALDESK`),
//!   so every monitor is reachable. The process must be Per-Monitor DPI
//!   Aware V2 (see `rapport_capture::windows::init_process`) so that display
//!   rectangles and system metrics are in physical pixels.
//! * Injection into the secure desktop (UAC, lock screen) or into windows of
//!   a higher integrity level is blocked by Windows (UIPI) unless running as
//!   a system service on that desktop — stage 3.
//! * **UIPI blocking is silent**: `SendInput` still reports success and
//!   `GetLastError` says nothing (documented by Microsoft, confirmed in
//!   T1-5 step 5 with an elevated Notepad). [`InputError::Blocked`] only
//!   covers the cases where Windows does return an error. Detecting an
//!   elevated foreground window must be done separately (stage 1.6 / 3).

use crate::keymap::{self, special};
use crate::{DisplayRect, InputError, InputInjector, LockState, MouseButton, MouseEvent};
use std::collections::HashSet;
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, GetLastError};
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBD_EVENT_FLAGS, KEYBDINPUT,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, MOUSE_EVENT_FLAGS,
    MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP,
    MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN,
    MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEEVENTF_XDOWN,
    MOUSEEVENTF_XUP, MOUSEINPUT, SendInput, VIRTUAL_KEY, VK_CAPITAL, VK_NUMLOCK, VK_PAUSE,
    VK_SCROLL,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GUITHREADINFO, GetForegroundWindow, GetGUIThreadInfo, GetWindowThreadProcessId, PostMessageW,
    WM_CHAR,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
    XBUTTON1, XBUTTON2,
};

/// Pause after posting text so following key events do not overtake it.
const TEXT_SETTLE: std::time::Duration = std::time::Duration::from_millis(15);

/// HID usages of the lock keys.
const HID_CAPS: u32 = 0x39;
const HID_NUM: u32 = 0x53;
const HID_SCROLL: u32 = 0x47;

#[derive(Default)]
pub struct SendInputInjector {
    displays: Vec<DisplayRect>,
    keys_down: Vec<u32>,
    buttons_down: HashSet<MouseButton>,
}

impl SendInputInjector {
    pub fn new() -> Self {
        Self::default()
    }

    fn send(inputs: &[INPUT]) -> Result<(), InputError> {
        if inputs.is_empty() {
            return Ok(());
        }
        // SAFETY: a slice of fully initialized INPUT structs and their size.
        let sent = unsafe { SendInput(inputs, std::mem::size_of::<INPUT>() as i32) };
        if sent as usize == inputs.len() {
            return Ok(());
        }
        // SAFETY: plain thread-local getter.
        let e = unsafe { GetLastError() };
        if e == ERROR_ACCESS_DENIED || sent == 0 {
            Err(InputError::Blocked)
        } else {
            Err(InputError::Platform(format!(
                "SendInput sent {sent}/{} ({e:?})",
                inputs.len()
            )))
        }
    }

    fn key_input(hid: u32, down: bool) -> Result<INPUT, InputError> {
        let up = if down {
            KEYBD_EVENT_FLAGS(0)
        } else {
            KEYEVENTF_KEYUP
        };
        let ki = if hid == special::PAUSE {
            KEYBDINPUT {
                wVk: VK_PAUSE,
                wScan: 0,
                dwFlags: up,
                time: 0,
                dwExtraInfo: 0,
            }
        } else {
            let pc = keymap::hid_to_pc(hid).ok_or(InputError::UnknownKey(hid))?;
            let ext = if pc.extended {
                KEYEVENTF_EXTENDEDKEY
            } else {
                KEYBD_EVENT_FLAGS(0)
            };
            KEYBDINPUT {
                wVk: VIRTUAL_KEY(0),
                wScan: u16::from(pc.code),
                dwFlags: KEYEVENTF_SCANCODE | ext | up,
                time: 0,
                dwExtraInfo: 0,
            }
        };
        Ok(INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 { ki },
        })
    }

    fn mouse_input(dx: i32, dy: i32, data: i32, flags: MOUSE_EVENT_FLAGS) -> INPUT {
        INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx,
                    dy,
                    // mouseData is a DWORD that carries signed wheel deltas.
                    mouseData: data as u32,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    fn button_flags(b: MouseButton, down: bool) -> (MOUSE_EVENT_FLAGS, i32) {
        match (b, down) {
            (MouseButton::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
            (MouseButton::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
            (MouseButton::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
            (MouseButton::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
            (MouseButton::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
            (MouseButton::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
            (MouseButton::Back, true) => (MOUSEEVENTF_XDOWN, i32::from(XBUTTON1)),
            (MouseButton::Back, false) => (MOUSEEVENTF_XUP, i32::from(XBUTTON1)),
            (MouseButton::Forward, true) => (MOUSEEVENTF_XDOWN, i32::from(XBUTTON2)),
            (MouseButton::Forward, false) => (MOUSEEVENTF_XUP, i32::from(XBUTTON2)),
        }
    }
}

/// Posts each UTF-16 unit of `s` as WM_CHAR.
fn post_chars(hwnd: HWND, s: &str) -> Result<(), InputError> {
    for unit in s.encode_utf16() {
        // SAFETY: posting a message to a window handle; a stale handle
        // makes the call fail, which we report.
        unsafe { PostMessageW(Some(hwnd), WM_CHAR, WPARAM(usize::from(unit)), LPARAM(1)) }
            .map_err(|e| InputError::Platform(format!("PostMessageW(WM_CHAR): {e}")))?;
    }
    Ok(())
}

/// How long the target gets to read the clipboard after Ctrl+V before we
/// put the user's content back.
const PASTE_SETTLE: std::time::Duration = std::time::Duration::from_millis(150);

impl SendInputInjector {
    /// Pastes `s` and restores the clipboard. Returns false (and touches
    /// nothing) if the clipboard holds anything we could not restore.
    fn paste_restoring(&mut self, s: &str) -> bool {
        let Some(saved) = crate::windows_clipboard::save_if_plain_text() else {
            return false;
        };
        if !crate::windows_clipboard::set_text(s) {
            crate::windows_clipboard::restore(&saved);
            return false;
        }
        // Ctrl+V with physical keys; not recorded in keys_down because both
        // are released immediately.
        const CTRL: u32 = 0xE0;
        const V: u32 = 0x19;
        let seq = [(CTRL, true), (V, true), (V, false), (CTRL, false)];
        let inputs: Result<Vec<INPUT>, InputError> =
            seq.iter().map(|&(k, d)| Self::key_input(k, d)).collect();
        let sent = inputs.and_then(|v| Self::send(&v)).is_ok();
        std::thread::sleep(PASTE_SETTLE);
        crate::windows_clipboard::restore(&saved);
        sent
    }
}

/// The control with keyboard focus inside the foreground window (falls
/// back to the foreground window itself).
fn focused_window() -> Option<HWND> {
    // SAFETY: plain getters; GUITHREADINFO.cbSize is set as required.
    unsafe {
        let fg = GetForegroundWindow();
        if fg.is_invalid() {
            return None;
        }
        let tid = GetWindowThreadProcessId(fg, None);
        let mut gi = GUITHREADINFO {
            cbSize: std::mem::size_of::<GUITHREADINFO>() as u32,
            ..Default::default()
        };
        if GetGUIThreadInfo(tid, &mut gi).is_ok() && !gi.hwndFocus.is_invalid() {
            Some(gi.hwndFocus)
        } else {
            Some(fg)
        }
    }
}

/// Converts a virtual-desktop pixel to SendInput's 0..65535 absolute units.
///
/// Windows maps an absolute value `n` back to pixel `floor(n * size / 65536)`
/// (relative to the virtual desktop origin), so we pick the smallest `n` that
/// lands on the wanted pixel.
pub fn to_absolute(px: i32, origin: i32, size: i32) -> i32 {
    if size <= 0 {
        return 0;
    }
    let p = i64::from((px - origin).clamp(0, size - 1));
    let n = (p * 65_536 + i64::from(size) - 1) / i64::from(size);
    n.clamp(0, 65_535) as i32
}

impl InputInjector for SendInputInjector {
    fn set_displays(&mut self, displays: &[DisplayRect]) {
        self.displays = displays.to_vec();
    }

    fn key(&mut self, hid_usage: u32, down: bool) -> Result<(), InputError> {
        let input = Self::key_input(hid_usage, down)?;
        Self::send(&[input])?;
        if down {
            if !self.keys_down.contains(&hid_usage) {
                self.keys_down.push(hid_usage);
            }
        } else {
            self.keys_down.retain(|k| *k != hid_usage);
        }
        Ok(())
    }

    fn text(&mut self, text: &str) -> Result<(), InputError> {
        // Post WM_CHAR to the control that has keyboard focus instead of
        // injecting VK_PACKET key events. T1-5 follow-up experiment: with
        // Microsoft Pinyin active (Chinese or English mode), VK_PACKET
        // injection garbled roughly half of 15 test lines, at random
        // positions and even ASCII digits; WM_CHAR (and clipboard paste)
        // delivered all 15 lines intact in both modes, including CJK and
        // emoji. WM_CHAR bypasses the keyboard queue and the IME, and does
        // not touch the user's clipboard.
        //
        // Exception: characters outside the BMP (emoji, rare CJK) arrive as
        // two WM_CHAR halves, which WeChat dropped and cmd garbled (T1-5).
        // Those segments are pasted via the clipboard when it can be
        // restored exactly (see `windows_clipboard`); otherwise they are
        // still posted as WM_CHAR, best effort.
        let hwnd = focused_window().ok_or(InputError::Blocked)?;
        for seg in crate::split_supplementary(text) {
            match seg {
                crate::TextSegment::Bmp(s) => post_chars(hwnd, s)?,
                crate::TextSegment::Supplementary(s) => {
                    if !self.paste_restoring(s) {
                        post_chars(hwnd, s)?;
                    }
                }
            }
        }
        // Posted messages and SendInput key events travel through different
        // queues; give the target a moment so a following key (e.g. Enter)
        // does not overtake the text.
        std::thread::sleep(TEXT_SETTLE);
        Ok(())
    }

    fn mouse(&mut self, event: MouseEvent) -> Result<(), InputError> {
        match event {
            MouseEvent::MoveAbsolute { display_id, x, y } => {
                let (px, py) = crate::to_desktop_pixel(&self.displays, display_id, x, y)?;
                // SAFETY: plain getters.
                let (vx, vy, vw, vh) = unsafe {
                    (
                        GetSystemMetrics(SM_XVIRTUALSCREEN),
                        GetSystemMetrics(SM_YVIRTUALSCREEN),
                        GetSystemMetrics(SM_CXVIRTUALSCREEN),
                        GetSystemMetrics(SM_CYVIRTUALSCREEN),
                    )
                };
                let input = Self::mouse_input(
                    to_absolute(px, vx, vw),
                    to_absolute(py, vy, vh),
                    0,
                    MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                );
                Self::send(&[input])
            }
            MouseEvent::MoveRelative { dx, dy } => {
                Self::send(&[Self::mouse_input(dx, dy, 0, MOUSEEVENTF_MOVE)])
            }
            MouseEvent::Button { button, down } => {
                let (flags, data) = Self::button_flags(button, down);
                Self::send(&[Self::mouse_input(0, 0, data, flags)])?;
                if down {
                    self.buttons_down.insert(button);
                } else {
                    self.buttons_down.remove(&button);
                }
                Ok(())
            }
            MouseEvent::Wheel { delta_x, delta_y } => {
                let mut v = Vec::new();
                if delta_y != 0 {
                    v.push(Self::mouse_input(0, 0, delta_y, MOUSEEVENTF_WHEEL));
                }
                if delta_x != 0 {
                    v.push(Self::mouse_input(0, 0, delta_x, MOUSEEVENTF_HWHEEL));
                }
                Self::send(&v)
            }
        }
    }

    fn sync_locks(&mut self, wanted: LockState) -> Result<(), InputError> {
        let toggled = |vk: VIRTUAL_KEY| {
            // SAFETY: plain getter; low bit = toggled on.
            unsafe { GetKeyState(i32::from(vk.0)) & 1 != 0 }
        };
        let mut v = Vec::new();
        for (on, vk, hid) in [
            (wanted.caps, VK_CAPITAL, HID_CAPS),
            (wanted.num, VK_NUMLOCK, HID_NUM),
            (wanted.scroll, VK_SCROLL, HID_SCROLL),
        ] {
            if toggled(vk) != on {
                v.push(Self::key_input(hid, true)?);
                v.push(Self::key_input(hid, false)?);
            }
        }
        Self::send(&v)
    }

    fn release_all(&mut self) -> Result<(), InputError> {
        let mut v = Vec::new();
        // Release in reverse order of pressing (modifiers usually first down).
        for hid in self.keys_down.iter().rev() {
            v.push(Self::key_input(*hid, false)?);
        }
        for b in &self.buttons_down {
            let (flags, data) = Self::button_flags(*b, false);
            v.push(Self::mouse_input(0, 0, data, flags));
        }
        let r = Self::send(&v);
        // Even if Windows refused some events, forget them: retrying "up"
        // events later could release keys the local user is now holding.
        self.keys_down.clear();
        self.buttons_down.clear();
        r
    }
}

impl Drop for SendInputInjector {
    fn drop(&mut self) {
        let _ = self.release_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Windows' inverse: absolute value -> pixel.
    fn back(n: i32, origin: i32, size: i32) -> i32 {
        origin + ((i64::from(n) * i64::from(size)) / 65_536) as i32
    }

    #[test]
    fn absolute_units_round_trip_every_pixel() {
        for (origin, size) in [
            (0, 1920),
            (0, 3840),
            (-1920, 5760),
            (0, 2560),
            (-2560, 6400),
        ] {
            for px in origin..origin + size {
                let n = to_absolute(px, origin, size);
                assert!((0..=65_535).contains(&n));
                assert_eq!(
                    back(n, origin, size),
                    px,
                    "origin {origin} size {size} px {px}"
                );
            }
        }
    }

    #[test]
    fn key_inputs_use_scancodes() {
        let i = SendInputInjector::key_input(0x04, true).unwrap(); // 'a'
        // SAFETY: we built a keyboard input.
        let ki = unsafe { i.Anonymous.ki };
        assert_eq!(ki.wScan, 0x1E);
        assert_eq!(ki.dwFlags, KEYEVENTF_SCANCODE);
        let i = SendInputInjector::key_input(0x52, false).unwrap(); // Up, release
        // SAFETY: as above.
        let ki = unsafe { i.Anonymous.ki };
        assert_eq!(
            ki.dwFlags,
            KEYEVENTF_SCANCODE | KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP
        );
        assert!(matches!(
            SendInputInjector::key_input(0x9999, true),
            Err(InputError::UnknownKey(0x9999))
        ));
    }
}

/// Diagnostics: whether text mode would currently paste emoji via the
/// clipboard (true) or fall back to WM_CHAR (false). Read-only.
pub fn emoji_paste_possible() -> bool {
    crate::windows_clipboard::save_if_plain_text().is_some()
}
