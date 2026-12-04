//! Keyboard capture (Windows): a low-level keyboard hook that takes every
//! physical key while the video window has keyboard focus, so Win, Alt+Tab,
//! Ctrl+Esc and similar shortcuts reach the remote computer instead of acting
//! locally. Ctrl+Alt+Home gives the keyboard back (milestones 1.7).
//!
//! The hook lives on its own thread with its own message loop. Windows calls a
//! low-level hook by sending a message to the installing thread and skips (and
//! eventually removes) the hook if that thread does not answer in time, so it
//! must not share the UI thread with WebView2 and Tauri.

use crate::session::ToNet;
use rapport_input::keymap::{pc_to_hid, special};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, mpsc as std_mpsc};
use std::thread::JoinHandle;
use tokio::sync::mpsc;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::SystemInformation::GetTickCount;
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, KEYBD_EVENT_FLAGS, KEYBDINPUT, KEYEVENTF_KEYUP, SendInput,
    VK_F24, VK_HOME, VK_NUMLOCK, VK_PAUSE,
};
use windows::Win32::UI::WindowsAndMessaging::*;

/// Posted to the video window when the release shortcut was pressed; the
/// window then gives focus back to the Tauri window (UI thread work).
pub const WM_RELEASE_KEYBOARD: u32 = WM_APP + 1;

/// Posted to the hook thread: reinstall the hook so it runs first.
const WM_REHOOK: u32 = WM_APP + 2;

/// While capturing, the hook is reinstalled this often. Windows calls the
/// most recently installed low-level hook first, and other software (remote
/// desktop tools, vendor utilities) may install theirs later and end the
/// chain without calling ours; seen on a real machine (2026-12-03).
const REHOOK_INTERVAL_MS: u32 = 1000;

/// HID usages used here (keyboard page 0x07).
mod hid {
    pub const LEFT_CTRL: u32 = 0xE0;
    pub const LEFT_ALT: u32 = 0xE2;
    pub const RIGHT_CTRL: u32 = 0xE4;
    pub const RIGHT_ALT: u32 = 0xE6;
    pub const NUM_LOCK: u32 = 0x53;
}

struct Shared {
    /// The video window and its top-level window, as integers (HWND is not
    /// `Send`).
    video: isize,
    root: isize,
    net: mpsc::UnboundedSender<ToNet>,
    /// HID usages currently held down: drops local auto-repeat and detects
    /// the release shortcut.
    pressed: HashSet<u32>,
}

/// True while the video window has keyboard focus. Set by the UI thread.
static ACTIVE: AtomicBool = AtomicBool::new(false);
static SHARED: Mutex<Option<Shared>> = Mutex::new(None);
/// Test events (injected F24) seen by the hook; see `self_test`.
static SELF_TEST_SEEN: AtomicU32 = AtomicU32::new(0);
/// Thread id of the running hook thread, 0 when none.
static HOOK_THREAD: AtomicU32 = AtomicU32::new(0);

/// The running hook thread; dropping it removes the hook.
pub struct KeyboardHook {
    thread_id: u32,
    thread: Option<JoinHandle<()>>,
}

impl KeyboardHook {
    /// Starts the hook thread for one session's video window.
    pub fn start(video: HWND, net: mpsc::UnboundedSender<ToNet>) -> Option<Self> {
        // SAFETY: reading the top-level ancestor of our own window.
        let root = unsafe { GetAncestor(video, GA_ROOT) };
        if let Ok(mut s) = SHARED.lock() {
            *s = Some(Shared {
                video: video.0 as isize,
                root: root.0 as isize,
                net,
                pressed: HashSet::new(),
            });
        }
        ACTIVE.store(false, Ordering::SeqCst);
        let (tx, rx) = std_mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("rapport-keyboard".into())
            .spawn(move || hook_thread(&tx))
            .ok()?;
        match rx.recv() {
            Ok(Some(thread_id)) => Some({
                HOOK_THREAD.store(thread_id, Ordering::SeqCst);
                Self {
                    thread_id,
                    thread: Some(thread),
                }
            }),
            _ => {
                let _ = thread.join();
                None
            }
        }
    }
}

impl Drop for KeyboardHook {
    fn drop(&mut self) {
        ACTIVE.store(false, Ordering::SeqCst);
        HOOK_THREAD.store(0, Ordering::SeqCst);
        // SAFETY: asking our own hook thread to leave its message loop.
        unsafe {
            let _ = PostThreadMessageW(self.thread_id, WM_QUIT, WPARAM(0), LPARAM(0));
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        if let Ok(mut s) = SHARED.lock() {
            *s = None;
        }
    }
}

/// Called by the video window on WM_SETFOCUS / WM_KILLFOCUS.
pub fn set_active(active: bool) {
    tracing::debug!("keyboard capture {}", if active { "on" } else { "off" });
    ACTIVE.store(active, Ordering::SeqCst);
    let thread = HOOK_THREAD.load(Ordering::SeqCst);
    if active && std::env::var_os("RAPPORT_KEYBOARD_SELFTEST").is_some() {
        std::thread::spawn(self_test);
    }
    if active && thread != 0 {
        // SAFETY: posting to our own hook thread.
        unsafe {
            let _ = PostThreadMessageW(thread, WM_REHOOK, WPARAM(0), LPARAM(0));
        }
    }
    if !active
        && let Ok(mut s) = SHARED.lock()
        && let Some(s) = s.as_mut()
    {
        s.pressed.clear();
    }
}

fn hook_thread(ready: &std_mpsc::Sender<Option<u32>>) {
    // SAFETY: installs a hook implemented in this module on this thread and
    // runs the message loop Windows needs to call it; the hook is removed
    // before the thread ends.
    unsafe {
        let mut msg = MSG::default();
        // Create this thread's message queue before anyone posts to it.
        let _ = PeekMessageW(&mut msg, None, WM_USER, WM_USER, PM_NOREMOVE);
        let Ok(inst) = GetModuleHandleW(None) else {
            let _ = ready.send(None);
            return;
        };
        let mut hook =
            match SetWindowsHookExW(WH_KEYBOARD_LL, Some(hook_proc), Some(inst.into()), 0) {
                Ok(h) => h,
                Err(e) => {
                    tracing::warn!("keyboard hook not installed: {e}");
                    let _ = ready.send(None);
                    return;
                }
            };
        tracing::debug!("keyboard hook installed");
        let _ = ready.send(Some(GetCurrentThreadId()));
        // Thread timer (no window): arrives as WM_TIMER with a null hwnd.
        let _ = SetTimer(None, 0, REHOOK_INTERVAL_MS, None);
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let rehook = match msg.message {
                WM_REHOOK => true,
                WM_TIMER if msg.hwnd.0.is_null() => ACTIVE.load(Ordering::SeqCst),
                _ => {
                    DispatchMessageW(&msg);
                    false
                }
            };
            if rehook {
                // Install the new hook before removing the old one, so no
                // key slips through in between.
                match SetWindowsHookExW(WH_KEYBOARD_LL, Some(hook_proc), Some(inst.into()), 0) {
                    Ok(h) => {
                        let _ = UnhookWindowsHookEx(hook);
                        hook = h;
                        if msg.message == WM_REHOOK {
                            tracing::debug!("keyboard hook moved to the front");
                        }
                    }
                    Err(e) => tracing::warn!("keyboard hook not reinstalled: {e}"),
                }
            }
        }
        let _ = UnhookWindowsHookEx(hook);
        tracing::debug!("keyboard hook removed");
    }
}

/// Maps a scancode (+ extended flag) and virtual key to a HID usage.
pub fn key_to_hid(scan: u8, extended: bool, vk: u16) -> Option<u32> {
    if vk == VK_PAUSE.0 {
        Some(special::PAUSE)
    } else if vk == VK_NUMLOCK.0 {
        Some(hid::NUM_LOCK)
    } else {
        pc_to_hid(scan, extended)
    }
}

/// What the hook does with one key event.
#[derive(Debug, PartialEq, Eq)]
enum HookAction {
    /// Not ours: let Windows handle it locally.
    Pass,
    /// Swallow and send to the remote computer.
    Send(u32, bool),
    /// Swallow without sending (local auto-repeat).
    Drop,
    /// The release shortcut: give the keyboard back to this computer.
    Release,
}

fn classify(pressed: &mut HashSet<u32>, hid: Option<u32>, vk: u16, down: bool) -> HookAction {
    let Some(hid) = hid else {
        return HookAction::Pass; // e.g. media keys without a mapping
    };
    if down {
        let ctrl = pressed.contains(&hid::LEFT_CTRL) || pressed.contains(&hid::RIGHT_CTRL);
        let alt = pressed.contains(&hid::LEFT_ALT) || pressed.contains(&hid::RIGHT_ALT);
        if vk == VK_HOME.0 && ctrl && alt {
            return HookAction::Release;
        }
        if !pressed.insert(hid) {
            return HookAction::Drop; // the remote OS does its own repeat
        }
    } else {
        // A key-up for a key pressed before we took over is forwarded too,
        // so the remote side never keeps a key down.
        pressed.remove(&hid);
    }
    HookAction::Send(hid, down)
}

extern "system" fn hook_proc(code: i32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 {
        // SAFETY: for WH_KEYBOARD_LL with HC_ACTION, lParam points to a
        // valid KBDLLHOOKSTRUCT for the duration of the call.
        let kb = unsafe { &*(lp.0 as *const KBDLLHOOKSTRUCT) };
        // Diagnostics: direction and how long Windows took to call us (it
        // skips hooks that are too slow). Never which key.
        if kb.vkCode == u32::from(VK_F24.0) && kb.flags.0 & LLKHF_INJECTED.0 != 0 {
            SELF_TEST_SEEN.fetch_add(1, Ordering::SeqCst);
        }
        let down = matches!(wp.0 as u32, WM_KEYDOWN | WM_SYSKEYDOWN);
        // SAFETY: plain query.
        let delay_ms = unsafe { GetTickCount() }.wrapping_sub(kb.time);
        tracing::debug!(
            "hook: called for a key {}, {delay_ms} ms after the event",
            if down { "press" } else { "release" }
        );
        if handle_key(kb, wp.0 as u32) {
            return LRESULT(1);
        }
    }
    // SAFETY: passing the event on to the next hook.
    unsafe { CallNextHookEx(None, code, wp, lp) }
}

/// Returns true to swallow the event.
fn handle_key(kb: &KBDLLHOOKSTRUCT, msg: u32) -> bool {
    // Diagnostics never say which key (session content, AGENTS.md section 6).
    if !ACTIVE.load(Ordering::SeqCst) {
        tracing::debug!("hook: capture off, passed on");
        return false;
    }
    // Synthetic input (on-screen keyboard, automation) keeps its normal
    // path and reaches the window as WM_KEYDOWN.
    if kb.flags.0 & LLKHF_INJECTED.0 != 0 {
        tracing::debug!("hook: injected event (flags {:#x}), passed on", kb.flags.0);
        return false;
    }
    let Ok(mut guard) = SHARED.try_lock() else {
        tracing::debug!("hook: state busy, passed on");
        return false;
    };
    let Some(s) = guard.as_mut() else {
        tracing::debug!("hook: no session, passed on");
        return false;
    };
    // The focus flag can lag behind activation changes; only act while our
    // window is really in front.
    // SAFETY: plain query.
    let fg = unsafe { GetForegroundWindow() }.0 as isize;
    if fg != s.root {
        tracing::debug!(
            "hook: foreground {fg:#x} is not ours {:#x}, passed on",
            s.root
        );
        return false;
    }
    let down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
    let vk = kb.vkCode as u16;
    let hid = key_to_hid(
        (kb.scanCode & 0xFF) as u8,
        kb.flags.0 & LLKHF_EXTENDED.0 != 0,
        vk,
    );
    // Never log which key (session content, AGENTS.md section 6).
    let action = classify(&mut s.pressed, hid, vk, down);
    tracing::debug!(
        "hook: {}",
        match action {
            HookAction::Pass => "unmapped, passed on",
            HookAction::Drop => "repeat dropped",
            HookAction::Send(..) => "sent to remote",
            HookAction::Release => "release shortcut",
        }
    );
    match action {
        HookAction::Pass => false,
        HookAction::Drop => true,
        HookAction::Send(hid, down) => {
            let _ = s.net.send(ToNet::Key { hid, down });
            true
        }
        HookAction::Release => {
            ACTIVE.store(false, Ordering::SeqCst);
            s.pressed.clear();
            let _ = s.net.send(ToNet::ReleaseAll);
            // SAFETY: posting to our own video window; it moves focus on
            // the UI thread.
            unsafe {
                let _ = PostMessageW(
                    Some(HWND(s.video as *mut core::ffi::c_void)),
                    WM_RELEASE_KEYBOARD,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
            tracing::info!("keyboard released to this computer (Ctrl+Alt+Home)");
            true
        }
    }
}

/// Diagnostic (RAPPORT_KEYBOARD_SELFTEST set): shortly after capture starts,
/// injects F24 down/up and reports whether the hook saw both events. F24 does
/// nothing on a normal computer.
fn self_test() {
    std::thread::sleep(std::time::Duration::from_millis(300));
    let key = |up: bool| INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: VK_F24,
                wScan: 0,
                dwFlags: if up {
                    KEYEVENTF_KEYUP
                } else {
                    KEYBD_EVENT_FLAGS(0)
                },
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    SELF_TEST_SEEN.store(0, Ordering::SeqCst);
    // SAFETY: the array outlives the call and the size is that of INPUT.
    let sent = unsafe { SendInput(&[key(false), key(true)], size_of::<INPUT>() as i32) };
    std::thread::sleep(std::time::Duration::from_millis(300));
    let root = SHARED
        .lock()
        .ok()
        .and_then(|s| s.as_ref().map(|s| s.root))
        .unwrap_or(0);
    // SAFETY: plain query.
    let fg = unsafe { GetForegroundWindow() }.0 as isize;
    tracing::info!(
        "keyboard self-test: injected {sent} of 2, hook saw {} of 2, foreground ours: {}",
        SELF_TEST_SEEN.load(Ordering::SeqCst),
        fg == root
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: u32 = 0x04;
    const HOME: u32 = 0x4A;
    const LWIN: u32 = 0xE3;

    #[test]
    fn keys_are_sent_and_auto_repeat_is_dropped() {
        let mut p = HashSet::new();
        assert_eq!(
            classify(&mut p, Some(A), 0x41, true),
            HookAction::Send(A, true)
        );
        assert_eq!(classify(&mut p, Some(A), 0x41, true), HookAction::Drop);
        assert_eq!(
            classify(&mut p, Some(A), 0x41, false),
            HookAction::Send(A, false)
        );
        assert!(p.is_empty());
    }

    #[test]
    fn windows_key_goes_to_the_remote_side() {
        let mut p = HashSet::new();
        assert_eq!(
            classify(&mut p, Some(LWIN), 0x5B, true),
            HookAction::Send(LWIN, true)
        );
        assert_eq!(
            classify(&mut p, Some(LWIN), 0x5B, false),
            HookAction::Send(LWIN, false)
        );
    }

    #[test]
    fn ctrl_alt_home_releases_the_keyboard() {
        let mut p = HashSet::new();
        classify(&mut p, Some(hid::LEFT_CTRL), 0x11, true);
        classify(&mut p, Some(hid::RIGHT_ALT), 0x12, true);
        assert_eq!(
            classify(&mut p, Some(HOME), VK_HOME.0, true),
            HookAction::Release
        );
        // Home alone is an ordinary key.
        let mut q = HashSet::new();
        assert_eq!(
            classify(&mut q, Some(HOME), VK_HOME.0, true),
            HookAction::Send(HOME, true)
        );
    }

    #[test]
    fn unmapped_keys_stay_local() {
        let mut p = HashSet::new();
        assert_eq!(classify(&mut p, None, 0xAF, true), HookAction::Pass);
    }

    #[test]
    fn stray_key_up_is_still_forwarded() {
        let mut p = HashSet::new();
        assert_eq!(
            classify(&mut p, Some(A), 0x41, false),
            HookAction::Send(A, false)
        );
    }

    #[test]
    fn pause_and_num_lock_use_their_virtual_keys() {
        assert_eq!(key_to_hid(0x45, false, VK_PAUSE.0), Some(special::PAUSE));
        assert_eq!(key_to_hid(0x45, true, VK_NUMLOCK.0), Some(hid::NUM_LOCK));
        assert_eq!(key_to_hid(0x1E, false, 0x41), Some(A));
    }
}
