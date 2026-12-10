//! Keyboard capture (Windows): a low-level keyboard hook that takes every
//! physical key while the video window has keyboard focus, so Win, Alt+Tab,
//! Ctrl+Esc and similar shortcuts reach the remote computer instead of acting
//! locally. Ctrl+Alt+Home gives the keyboard back (milestones 1.7).
//!
//! The hook runs in a helper process: this executable started again with
//! `--keyboard-hook`. There is one helper for the whole process, whatever
//! the number of sessions; its keys go to the session whose video window
//! has the focus (`keyroute`, `docs/stage2-client-design.md` §8.2). While a process hosting WebView2 owns a low-level
//! keyboard hook and is in the foreground, Windows calls no low-level hook at
//! all, its own or anyone else's; without one in the process, hooks work.
//! Measured on Windows 11 (2026-12-04): an in-process hook saw 0 of 2 test
//! events, a hook in another process 2 of 2.
//!
//! The helper talks to this process over its standard input and output,
//! one line per message:
//!
//! - to the helper: `on <top-level hwnd> <video hwnd>` (capture starts) and
//!   `off`; end of input makes it remove the hook and exit;
//! - from the helper: `k <hid usage> <1|0>` (key down/up for the remote side).
//!
//! On the release shortcut the helper posts [`WM_RELEASE_KEYBOARD`] to the
//! video window. Nothing here logs which key was pressed (AGENTS.md section 6).

use crate::keyroute::{KeySink, KeyboardRouter};
use crate::session::ToNet;
use rapport_crypto::SessionId;
use rapport_input::keymap::{pc_to_hid, special};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::os::windows::process::CommandExt;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use tokio::sync::mpsc;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, KEYBD_EVENT_FLAGS, KEYBDINPUT, KEYEVENTF_KEYUP, SendInput,
    VK_F24, VK_HOME, VK_NUMLOCK, VK_PAUSE,
};
use windows::Win32::UI::WindowsAndMessaging::*;

/// Command-line switch that runs this executable as the hook helper.
pub const HELPER_ARG: &str = "--keyboard-hook";

/// Posted to the video window when the release shortcut was pressed; the
/// window then gives focus back to the Tauri window (UI thread work).
pub const WM_RELEASE_KEYBOARD: u32 = WM_APP + 1;

/// `CREATE_NO_WINDOW`: the helper gets no console window of its own.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Longest line accepted on either pipe.
const MAX_LINE: usize = 64;

/// HID usages used here (keyboard page 0x07).
mod hid {
    pub const LEFT_CTRL: u32 = 0xE0;
    pub const LEFT_ALT: u32 = 0xE2;
    pub const RIGHT_CTRL: u32 = 0xE4;
    pub const RIGHT_ALT: u32 = 0xE6;
    pub const NUM_LOCK: u32 = 0x53;
}

/// The capture target in the helper process (as integers: HWND is not
/// `Send`), set by `on`. One pair: the helper captures for one window at a
/// time.
static ROOT: AtomicIsize = AtomicIsize::new(0);
static VIDEO: AtomicIsize = AtomicIsize::new(0);

// ---------------------------------------------------------------- main side

impl KeySink for mpsc::UnboundedSender<ToNet> {
    fn key(&self, hid: u32, down: bool) {
        let _ = self.send(ToNet::Key { hid, down });
    }
}

type Router = KeyboardRouter<SessionId, mpsc::UnboundedSender<ToNet>>;

/// Which session gets the hook's keys (design §8.2).
static ROUTER: LazyLock<Mutex<Router>> = LazyLock::new(Mutex::default);

/// The one helper process, while any session takes keys.
static HELPER: Mutex<Option<Helper>> = Mutex::new(None);

fn router() -> MutexGuard<'static, Router> {
    ROUTER.lock().unwrap_or_else(PoisonError::into_inner)
}

fn helper() -> MutexGuard<'static, Option<Helper>> {
    HELPER.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The running helper; dropping it ends the helper and removes the hook.
struct Helper {
    child: Child,
    stdin: Option<ChildStdin>,
    reader: Option<JoinHandle<()>>,
}

impl Helper {
    fn start() -> Option<Self> {
        let exe = std::env::current_exe()
            .inspect_err(|e| tracing::warn!("keyboard helper not started: {e}"))
            .ok()?;
        let mut child = Command::new(exe)
            .arg(HELPER_ARG)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .inspect_err(|e| tracing::warn!("keyboard helper not started: {e}"))
            .ok()?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        };
        let reader = std::thread::Builder::new()
            .name("rapport-keyboard".into())
            .spawn(move || {
                for line in BufReader::new(stdout).lines() {
                    let Ok(line) = line else { break };
                    match parse_key_line(&line) {
                        Some((hid, down)) => {
                            router().key(hid, down);
                        }
                        None => tracing::warn!("keyboard helper: unexpected message ignored"),
                    }
                }
            })
            .ok();
        tracing::debug!("keyboard helper started");
        Some(Self {
            child,
            stdin: Some(stdin),
            reader,
        })
    }

    fn send(&mut self, line: &str) {
        if let Some(stdin) = self.stdin.as_mut()
            && let Err(e) = stdin.write_all(line.as_bytes())
        {
            tracing::warn!("keyboard helper unreachable: {e}");
        }
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        // Closing its input makes the helper exit; kill covers a stuck one.
        self.stdin = None;
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(r) = self.reader.take() {
            let _ = r.join();
        }
        tracing::debug!("keyboard helper stopped");
    }
}

/// A session that takes keys (not view-only). Starts the helper with the
/// first one. Returns false if the hook cannot run: keys then reach the
/// session only through its window (no system shortcuts).
pub fn register(session: SessionId, net: mpsc::UnboundedSender<ToNet>) -> bool {
    let mut h = helper();
    if h.is_none() {
        *h = Helper::start();
    }
    if h.is_none() {
        return false;
    }
    router().add(session, net);
    true
}

/// The session ended (UI thread, before its window is destroyed). Stops
/// the helper after the last one.
pub fn unregister(session: SessionId) {
    let (had_focus, empty) = {
        let mut r = router();
        (r.remove(session), r.is_empty())
    };
    let mut h = helper();
    if had_focus && let Some(helper) = h.as_mut() {
        helper.send("off\n");
    }
    // Dropped outside both locks: its reader thread takes the router lock.
    let stopped = if empty { h.take() } else { None };
    drop(h);
    drop(stopped);
}

/// Called by a session's video window on WM_SETFOCUS (`Some`) and
/// WM_KILLFOCUS (`None`). Focus leaves one window before it reaches the
/// next, so the keys held for the old session are released first.
pub fn set_focus(target: Option<(SessionId, HWND)>) {
    tracing::debug!(
        "keyboard capture {}",
        if target.is_some() { "on" } else { "off" }
    );
    let session = target.map(|(s, _)| s);
    let taken = {
        let mut r = router();
        r.focus(session);
        r.focused().is_some()
    };
    let line = match target {
        Some((_, video)) if taken => {
            // SAFETY: reading the top-level ancestor of our own window.
            let root = unsafe { GetAncestor(video, GA_ROOT) };
            format!("on {} {}\n", root.0 as isize, video.0 as isize)
        }
        _ => String::from("off\n"),
    };
    if let Some(helper) = helper().as_mut() {
        helper.send(&line);
    }
}

fn parse_key_line(line: &str) -> Option<(u32, bool)> {
    if line.len() > MAX_LINE {
        return None;
    }
    let mut it = line.split(' ');
    if it.next()? != "k" {
        return None;
    }
    let hid: u32 = it.next()?.parse().ok()?;
    let down = match it.next()? {
        "1" => true,
        "0" => false,
        _ => return None,
    };
    (it.next().is_none() && hid <= 0xFFFF).then_some((hid, down))
}

// -------------------------------------------------------------- helper side

/// True while the video window has keyboard focus (helper process).
static ACTIVE: AtomicBool = AtomicBool::new(false);
/// HID usages currently held down: drops local auto-repeat and detects the
/// release shortcut (helper process).
static PRESSED: Mutex<Option<HashSet<u32>>> = Mutex::new(None);
/// Test events (injected F24) seen by the hook; see `self_test`.
static SELF_TEST_SEEN: AtomicU32 = AtomicU32::new(0);

#[derive(Debug, PartialEq, Eq)]
enum Control {
    On { root: isize, video: isize },
    Off,
}

fn parse_control(line: &str) -> Option<Control> {
    if line.len() > MAX_LINE {
        return None;
    }
    let mut it = line.split(' ');
    let c = match it.next()? {
        "on" => Control::On {
            root: it.next()?.parse().ok()?,
            video: it.next()?.parse().ok()?,
        },
        "off" => Control::Off,
        _ => return None,
    };
    it.next().is_none().then_some(c)
}

/// Entry point of the helper process. Returns the process exit code.
pub fn run_helper() -> i32 {
    // SAFETY: installs a hook implemented in this module on this thread and
    // runs the message loop Windows needs to call it; the hook is removed
    // before returning.
    unsafe {
        let mut msg = MSG::default();
        // Create this thread's message queue before anyone posts to it.
        let _ = PeekMessageW(&mut msg, None, WM_USER, WM_USER, PM_NOREMOVE);
        let Ok(inst) = GetModuleHandleW(None) else {
            return 1;
        };
        let hook = match SetWindowsHookExW(WH_KEYBOARD_LL, Some(hook_proc), Some(inst.into()), 0) {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!("keyboard hook not installed: {e}");
                return 1;
            }
        };
        tracing::debug!("keyboard hook installed (helper process)");
        let main_thread = GetCurrentThreadId();
        std::thread::spawn(move || {
            read_controls();
            // Asking this process's hook thread to leave its loop (inside
            // the outer unsafe block).
            let _ = PostThreadMessageW(main_thread, WM_QUIT, WPARAM(0), LPARAM(0));
        });
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            DispatchMessageW(&msg);
        }
        let _ = UnhookWindowsHookEx(hook);
        tracing::debug!("keyboard hook removed");
    }
    0
}

/// Reads `on` / `off` from the main process until its pipe closes.
fn read_controls() {
    let selftest = std::env::var_os("RAPPORT_KEYBOARD_SELFTEST").is_some();
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let control = parse_control(&line);
        if let Ok(mut p) = PRESSED.lock() {
            *p = Some(HashSet::new());
        }
        match control {
            Some(Control::On { root, video }) => {
                ROOT.store(root, Ordering::SeqCst);
                VIDEO.store(video, Ordering::SeqCst);
                ACTIVE.store(true, Ordering::SeqCst);
                if selftest {
                    std::thread::spawn(self_test);
                }
            }
            Some(Control::Off) => ACTIVE.store(false, Ordering::SeqCst),
            None => tracing::warn!("keyboard helper: unexpected control ignored"),
        }
    }
    ACTIVE.store(false, Ordering::SeqCst);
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
        if kb.vkCode == u32::from(VK_F24.0) && kb.flags.0 & LLKHF_INJECTED.0 != 0 {
            SELF_TEST_SEEN.fetch_add(1, Ordering::SeqCst);
        }
        if handle_key(kb, wp.0 as u32) {
            return LRESULT(1);
        }
    }
    // SAFETY: passing the event on to the next hook.
    unsafe { CallNextHookEx(None, code, wp, lp) }
}

/// Returns true to swallow the event.
fn handle_key(kb: &KBDLLHOOKSTRUCT, msg: u32) -> bool {
    if !ACTIVE.load(Ordering::SeqCst) {
        return false;
    }
    // Synthetic input (on-screen keyboard, automation) keeps its normal
    // path and reaches the window as WM_KEYDOWN.
    if kb.flags.0 & LLKHF_INJECTED.0 != 0 {
        return false;
    }
    // The focus flag can lag behind activation changes; only act while our
    // window is really in front.
    // SAFETY: plain query.
    let fg = unsafe { GetForegroundWindow() }.0 as isize;
    if fg != ROOT.load(Ordering::SeqCst) {
        tracing::debug!("hook: another window is in front, passed on");
        return false;
    }
    let Ok(mut guard) = PRESSED.try_lock() else {
        return false;
    };
    let pressed = guard.get_or_insert_with(HashSet::new);
    let down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
    let vk = kb.vkCode as u16;
    let hid = key_to_hid(
        (kb.scanCode & 0xFF) as u8,
        kb.flags.0 & LLKHF_EXTENDED.0 != 0,
        vk,
    );
    let action = classify(pressed, hid, vk, down);
    // Never which key (AGENTS.md section 6).
    tracing::debug!(
        "hook: key {} {}",
        if down { "press" } else { "release" },
        match action {
            HookAction::Pass => "unmapped, stays local",
            HookAction::Drop => "repeat dropped",
            HookAction::Send(..) => "sent to remote",
            HookAction::Release => "release shortcut",
        }
    );
    match action {
        HookAction::Pass => false,
        HookAction::Drop => true,
        HookAction::Send(hid, down) => {
            let mut out = std::io::stdout().lock();
            let sent = writeln!(out, "k {hid} {}", u8::from(down)).and_then(|()| out.flush());
            if sent.is_err() {
                // The main process is gone; stop taking keys.
                ACTIVE.store(false, Ordering::SeqCst);
                return false;
            }
            true
        }
        HookAction::Release => {
            ACTIVE.store(false, Ordering::SeqCst);
            pressed.clear();
            // SAFETY: posting to the main process's video window; it moves
            // focus on its UI thread (and tells the remote side to release
            // all keys when it loses focus).
            unsafe {
                let _ = PostMessageW(
                    Some(HWND(VIDEO.load(Ordering::SeqCst) as *mut core::ffi::c_void)),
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
    let root = ROOT.load(Ordering::SeqCst);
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

    #[test]
    fn helper_messages_round_trip() {
        assert_eq!(parse_key_line("k 227 1"), Some((0xE3, true)));
        assert_eq!(parse_key_line("k 4 0"), Some((4, false)));
        assert_eq!(
            parse_control("on 1234 5678"),
            Some(Control::On {
                root: 1234,
                video: 5678
            })
        );
        assert_eq!(parse_control("off"), Some(Control::Off));
    }

    #[test]
    fn malformed_helper_messages_are_rejected() {
        for bad in [
            "",
            "k",
            "k 4",
            "k 4 2",
            "k x 1",
            "k 4 1 extra",
            "k 70000 1",
            "x 4 1",
        ] {
            assert_eq!(parse_key_line(bad), None, "{bad:?}");
        }
        for bad in ["", "on", "on 1", "on a b", "on 1 2 3", "off now", "of"] {
            assert_eq!(parse_control(bad), None, "{bad:?}");
        }
        let long = format!("k 4 1{}", " ".repeat(100));
        assert_eq!(parse_key_line(&long), None);
    }
}
