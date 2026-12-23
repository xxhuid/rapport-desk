//! Win32 shell: a tray icon with its menu and balloons, and the topmost
//! "being controlled" indicator with its "Disconnect" button (security
//! rule 5). Runs on the main thread's message loop; the agent itself runs
//! on a tokio runtime and is reached only through [`UiContext`].
//!
//! A trust prompt (`docs/stage2-trusted-devices-design.md` §3.3) is a small
//! topmost window with "Allow" and "Deny"; closing it denies. Remote input
//! is paused while it is open, and it is excluded from capture too.
//!
//! The indicator is excluded from screen capture
//! (`WDA_EXCLUDEFROMCAPTURE`, design §8.2) so it does not cover the
//! controller's view. Ignoring remote clicks on it (only physical input,
//! `security.md` §5.4) comes with the stage 3 input hooks.

use std::cell::RefCell;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, GlobalFree, HANDLE, HWND, LPARAM, LRESULT,
    POINT, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{DEFAULT_GUI_FONT, GetStockObject};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIIF_WARNING, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW, Shell_NotifyIconW, ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, BS_DEFPUSHBUTTON, BS_PUSHBUTTON, CreateIcon, CreatePopupMenu, CreateWindowExW,
    DefWindowProcW, DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos,
    GetDlgItem, GetMessageW, GetSystemMetrics, HICON, HMENU, IDC_ARROW, KillTimer, LoadCursorW,
    MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MF_CHECKED, MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG,
    MessageBoxW, PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW,
    SM_CXSCREEN, SM_CXSMICON, SM_CYSCREEN, SW_HIDE, SW_SHOWNOACTIVATE, SW_SHOWNORMAL, SendMessageW,
    SetForegroundWindow, SetTimer, SetWindowDisplayAffinity, SetWindowTextW, ShowWindow,
    TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage,
    WDA_EXCLUDEFROMCAPTURE, WM_APP, WM_CLOSE, WM_COMMAND, WM_DESTROY, WM_ENDSESSION, WM_LBUTTONUP,
    WM_NULL, WM_RBUTTONUP, WM_SETFONT, WM_TIMER, WNDCLASSW, WS_BORDER, WS_CAPTION, WS_CHILD,
    WS_DISABLED, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_OVERLAPPED, WS_POPUP,
    WS_SYSMENU, WS_VISIBLE,
};

use super::UiContext;
use crate::shell::{self, Notice, ShellCommand, Texts, TrustPrompt, View, ViewStatus};

const WM_TRAY: u32 = WM_APP + 1;
const TIMER_ID: usize = 1;
const TIMER_MS: u32 = 200;
const ID_COPY: u32 = 1;
const ID_DISCONNECT: u32 = 2;
const ID_LOGS: u32 = 3;
const ID_AUTOSTART: u32 = 4;
const ID_QUIT: u32 = 5;
const ID_SETTINGS: u32 = 6;
/// `NIN_BALLOONUSERCLICK` (WM_USER + 5): the user clicked the balloon.
const NIN_BALLOONUSERCLICK: u32 = 0x0400 + 5;
/// The client next to this program, and the page it opens.
const CLIENT_EXE: &str = "rapport-client.exe";
const SETTINGS_ARGS: &str = "--page unattended";
const ID_BUTTON: u32 = 100;
const INDICATOR_W: i32 = 480;
const INDICATOR_H: i32 = 44;
const ID_TRUST_ALLOW: u32 = 101;
const ID_TRUST_DENY: u32 = 102;
const PROMPT_W: i32 = 460;
const PROMPT_H: i32 = 230;
const PROMPT_CLASS: &str = "RapportAgentTrust";
/// The prompt's buttons start disabled and are enabled after this long, so
/// a click or key aimed at where the prompt appears cannot answer it
/// (review of PR #72, H1).
const PROMPT_ARM_TIMER: usize = 2;
const PROMPT_ARM_MS: u32 = 1000;
/// How long the end of the Windows session waits for the agent to stop.
/// Windows ends a program that takes longer than about 5 seconds.
const END_SESSION_WAIT: Duration = Duration::from_millis(4500);

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Copies `s` into a fixed UTF-16 field, truncated, NUL-terminated.
fn put(dst: &mut [u16], s: &str) {
    let mut n = 0;
    for (d, c) in dst.iter_mut().zip(s.encode_utf16()) {
        *d = c;
        n += 1;
    }
    let end = n.min(dst.len().saturating_sub(1));
    dst[end] = 0;
}

/// Holds the `Local\rapport-agent` mutex while the agent runs.
pub struct Instance(HANDLE);

impl Drop for Instance {
    fn drop(&mut self) {
        // SAFETY: the handle came from CreateMutexW.
        unsafe { CloseHandle(self.0) };
    }
}

/// `None` when another agent with the same mutex `name` runs in this
/// session (design §8.3; [`crate::shell::instance_name`]).
pub fn single_instance(name: &str) -> Option<Instance> {
    let name = wide(name);
    // SAFETY: NUL-terminated name; default security; not initially owned.
    let h = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    // SAFETY: reads the calling thread's last error, set by CreateMutexW.
    let err = unsafe { GetLastError() };
    if h.is_null() {
        // Cannot tell; do not block the start.
        tracing::warn!("cannot create the single-instance mutex ({err})");
        return Some(Instance(h));
    }
    if err == ERROR_ALREADY_EXISTS {
        // SAFETY: opened above.
        unsafe { CloseHandle(h) };
        return None;
    }
    Some(Instance(h))
}

/// A modal message box (the release build has no console).
pub fn message_box(title: &str, text: &str, error: bool) {
    let (t, x) = (wide(title), wide(text));
    let icon = if error {
        MB_ICONERROR
    } else {
        MB_ICONINFORMATION
    };
    // SAFETY: NUL-terminated strings; no owner window.
    unsafe { MessageBoxW(std::ptr::null_mut(), x.as_ptr(), t.as_ptr(), MB_OK | icon) };
}

/// A filled circle icon in the given colour (tray states).
fn circle_icon(size: i32, rgb: (u8, u8, u8), ring: bool) -> HICON {
    let n = size.max(8) as usize;
    let mut xor = vec![0u8; n * n * 4];
    let c = (n as f32 - 1.0) / 2.0;
    let r = n as f32 / 2.0 - 0.5;
    for y in 0..n {
        for x in 0..n {
            let d = ((x as f32 - c).powi(2) + (y as f32 - c).powi(2)).sqrt();
            let a = (r - d + 0.5).clamp(0.0, 1.0);
            // A white centre marks "being controlled".
            let white = ring && d < r * 0.4;
            let (rr, gg, bb) = if white { (255, 255, 255) } else { rgb };
            let i = (y * n + x) * 4;
            xor[i] = bb;
            xor[i + 1] = gg;
            xor[i + 2] = rr;
            xor[i + 3] = (a * 255.0) as u8;
        }
    }
    let and = vec![0u8; n.div_ceil(16) * 2 * n];
    // SAFETY: the bit arrays have the sizes CreateIcon expects for an
    // `n`×`n` icon (1-bit AND rows padded to 16 bits, 32-bit colour).
    unsafe {
        CreateIcon(
            GetModuleHandleW(std::ptr::null()),
            n as i32,
            n as i32,
            1,
            32,
            and.as_ptr(),
            xor.as_ptr(),
        )
    }
}

struct Ui {
    ctx: UiContext,
    hwnd: HWND,
    indicator: HWND,
    label: HWND,
    icons: [HICON; 3],
    view: View,
    texts: Texts,
    shown_notice: u64,
    /// The last balloon opens the settings when clicked.
    balloon_opens_settings: bool,
    taskbar_created: u32,
    /// The open trust prompt: its session's prompt and its window.
    prompt: Option<(TrustPrompt, HWND)>,
}

thread_local! {
    static UI: RefCell<Option<Ui>> = const { RefCell::new(None) };
}

impl Ui {
    fn icon_for(&self) -> HICON {
        if !self.view.sessions.is_empty() {
            self.icons[2]
        } else if self.view.status == ViewStatus::Online {
            self.icons[0]
        } else {
            self.icons[1]
        }
    }

    fn nid(&self) -> NOTIFYICONDATAW {
        // SAFETY: NOTIFYICONDATAW is plain data; all-zero is a valid start.
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = self.hwnd;
        nid.uID = 1;
        nid
    }

    fn tray(&self, add: bool) {
        let mut nid = self.nid();
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY;
        nid.hIcon = self.icon_for();
        put(&mut nid.szTip, &self.texts.tooltip);
        // SAFETY: `nid` is fully initialised for these flags.
        unsafe { Shell_NotifyIconW(if add { NIM_ADD } else { NIM_MODIFY }, &nid) };
    }

    fn balloon(&self, title: &str, text: &str, warning: bool) {
        let mut nid = self.nid();
        nid.uFlags = NIF_INFO;
        put(&mut nid.szInfoTitle, title);
        put(&mut nid.szInfo, text);
        nid.dwInfoFlags = if warning { NIIF_WARNING } else { NIIF_INFO };
        // SAFETY: as above.
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) };
    }

    fn apply(&mut self, view: View) {
        self.texts = shell::texts(&self.ctx.localizer, &view);
        self.view = view;
        self.tray(false);
        match &self.texts.indicator {
            Some(text) => {
                let w = wide(text);
                // SAFETY: valid window handles and a NUL-terminated text.
                unsafe {
                    SetWindowTextW(self.label, w.as_ptr());
                    ShowWindow(self.indicator, SW_SHOWNOACTIVATE);
                }
            }
            // SAFETY: valid window handle.
            None => unsafe {
                ShowWindow(self.indicator, SW_HIDE);
            },
        }
        self.sync_prompt();
        if let Some((seq, n)) = self.view.notice.clone()
            && seq > self.shown_notice
        {
            self.shown_notice = seq;
            let (title, text) = shell::notice_text(&self.ctx.localizer, &n);
            let warning = !matches!(n, Notice::DeviceIdChanged { .. });
            self.balloon_opens_settings = n.opens_settings();
            self.balloon(&title, &text, warning);
        }
    }

    /// The settings live in the client: say so when it cannot be started,
    /// rather than leave the click without effect.
    fn no_client(&mut self) {
        let l = &self.ctx.localizer;
        let title = l.format("agent-notice-no-client-title", None);
        let text = l.format("agent-notice-no-client", None);
        self.balloon_opens_settings = false;
        self.balloon(&title, &text, true);
    }

    /// Opens, keeps or closes the trust prompt to match the view.
    fn sync_prompt(&mut self) {
        let wanted = self.view.trust_prompt.clone();
        if self.prompt.as_ref().map(|(p, _)| p) == wanted.as_ref() {
            return;
        }
        if let Some((_, hwnd)) = self.prompt.take() {
            // SAFETY: a window this shell created; WM_DESTROY for it does
            // not need `UI`.
            unsafe { DestroyWindow(hwnd) };
        }
        if let Some(p) = wanted {
            match prompt_window(&shell::prompt_texts(&self.ctx.localizer, &p)) {
                Some(hwnd) => self.prompt = Some((p, hwnd)),
                // Unanswered, it times out (and is refused) on its own.
                None => tracing::warn!("cannot show the trust prompt"),
            }
        }
    }

    /// The person at this computer answered the prompt in window `hwnd`.
    fn answer(&mut self, hwnd: HWND, allow: bool) {
        if self.prompt.as_ref().is_some_and(|(_, h)| *h == hwnd)
            && let Some((p, hwnd)) = self.prompt.take()
        {
            let _ = self.ctx.commands.send(ShellCommand::TrustAnswer {
                session: p.session,
                allow,
            });
            // SAFETY: as in `sync_prompt`.
            unsafe { DestroyWindow(hwnd) };
        }
    }

    fn end_sessions(&self) {
        for (id, _) in &self.view.sessions {
            let _ = self.ctx.commands.send(ShellCommand::EndSession(*id));
        }
    }

    /// Builds the tray menu; the caller shows it without holding `UI`
    /// (TrackPopupMenu runs a nested message loop).
    fn menu(&self) -> HMENU {
        // SAFETY: plain menu calls on a menu this function creates.
        unsafe {
            let m = CreatePopupMenu();
            let add = |flags: u32, id: u32, text: &str| {
                let w = wide(text);
                AppendMenuW(m, flags, id as usize, w.as_ptr());
            };
            let id_flags = if self.view.device_id.is_some() {
                MF_STRING
            } else {
                MF_STRING | MF_GRAYED
            };
            add(id_flags, ID_COPY, &self.texts.device_id);
            add(MF_STRING | MF_GRAYED, 0, &self.texts.status);
            AppendMenuW(m, MF_SEPARATOR, 0, std::ptr::null());
            if let Some(d) = &self.texts.disconnect {
                add(MF_STRING, ID_DISCONNECT, d);
            }
            add(MF_STRING, ID_SETTINGS, &self.texts.settings);
            add(MF_STRING, ID_LOGS, &self.texts.open_logs);
            let mut auto = MF_STRING;
            if self.ctx.autostart {
                auto |= MF_CHECKED;
            }
            if !self.ctx.manages_autostart {
                auto |= MF_GRAYED;
            }
            add(auto, ID_AUTOSTART, &self.texts.autostart);
            AppendMenuW(m, MF_SEPARATOR, 0, std::ptr::null());
            add(MF_STRING, ID_QUIT, &self.texts.quit);
            m
        }
    }

    fn command(&mut self, id: u32) {
        match id {
            ID_COPY => {
                if let Some(d) = &self.view.device_id {
                    copy_text(self.hwnd, d);
                }
            }
            ID_DISCONNECT | ID_BUTTON => self.end_sessions(),
            ID_SETTINGS => {
                if !open_settings(self.hwnd) {
                    self.no_client();
                }
            }
            ID_LOGS => {
                let _ = std::fs::create_dir_all(&self.ctx.logs_dir);
                let (op, path) = (wide("open"), wide(&self.ctx.logs_dir.to_string_lossy()));
                // SAFETY: NUL-terminated strings.
                unsafe {
                    ShellExecuteW(
                        self.hwnd,
                        op.as_ptr(),
                        path.as_ptr(),
                        std::ptr::null(),
                        std::ptr::null(),
                        SW_SHOWNORMAL,
                    )
                };
            }
            ID_AUTOSTART if self.ctx.manages_autostart => {
                let on = !self.ctx.autostart;
                match crate::autostart::apply(on)
                    .map_err(|e| e.to_string())
                    .and_then(|()| {
                        crate::config::AgentConfig::set_autostart(&self.ctx.config_file, on)
                            .map_err(|e| e.to_string())
                    }) {
                    Ok(()) => {
                        self.ctx.autostart = on;
                        tracing::info!("autostart turned {}", if on { "on" } else { "off" });
                    }
                    Err(e) => tracing::warn!("cannot change autostart: {e}"),
                }
            }
            ID_QUIT => {
                let _ = self.ctx.commands.send(ShellCommand::Quit);
                // Posted, not DestroyWindow here: this runs while `UI` is
                // borrowed, and WM_DESTROY needs it to end the message loop.
                // SAFETY: our own window.
                unsafe { PostMessageW(self.hwnd, WM_CLOSE, 0, 0) };
            }
            _ => {}
        }
    }
}

/// Starts the client on its remote access settings page; a client already
/// running switches to that page instead (unattended design §2.1).
/// `false` if the client is missing or would not start.
fn open_settings(hwnd: HWND) -> bool {
    let client = match std::env::current_exe() {
        Ok(exe) => exe.with_file_name(CLIENT_EXE),
        Err(e) => {
            tracing::warn!("cannot find the client: {e}");
            return false;
        }
    };
    if !client.is_file() {
        tracing::warn!("no {CLIENT_EXE} next to the agent");
        return false;
    }
    let (op, file, args) = (
        wide("open"),
        wide(&client.to_string_lossy()),
        wide(SETTINGS_ARGS),
    );
    // SAFETY: NUL-terminated strings that outlive the call.
    let r = unsafe {
        ShellExecuteW(
            hwnd,
            op.as_ptr(),
            file.as_ptr(),
            args.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    // Values above 32 mean success.
    if r as usize <= 32 {
        tracing::warn!("cannot start the client ({})", r as usize);
        return false;
    }
    true
}

fn copy_text(hwnd: HWND, text: &str) {
    let w = wide(text);
    let bytes = w.len() * 2;
    // SAFETY: standard clipboard sequence; the global memory is `bytes`
    // long, filled before SetClipboardData takes ownership, and freed only
    // if that fails.
    unsafe {
        if OpenClipboard(hwnd) == 0 {
            return;
        }
        EmptyClipboard();
        let mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if !mem.is_null() {
            let p = GlobalLock(mem).cast::<u16>();
            if !p.is_null() {
                std::ptr::copy_nonoverlapping(w.as_ptr(), p, w.len());
                GlobalUnlock(mem);
                if SetClipboardData(u32::from(CF_UNICODETEXT), mem).is_null() {
                    GlobalFree(mem);
                }
            } else {
                GlobalFree(mem);
            }
        }
        CloseClipboard();
    }
}

/// Runs `f` on the UI state unless it is already borrowed (a nested
/// message loop re-entered the window procedure).
fn with_ui<R>(f: impl FnOnce(&mut Ui) -> R) -> Option<R> {
    UI.with(|cell| cell.try_borrow_mut().ok()?.as_mut().map(f))
}

/// Windows is ending the session and may end this process as soon as the
/// window procedure returns: tells the agent to stop and waits until it has
/// (sessions hung up, input released, `agent_stopped` in the audit log).
fn end_session() {
    let Some(view) = with_ui(|ui| {
        let _ = ui.ctx.commands.send(ShellCommand::SessionEnding);
        ui.ctx.view.clone()
    }) else {
        return;
    };
    let deadline = Instant::now() + END_SESSION_WAIT;
    // The agent drops its side of the view when it has stopped.
    while view.has_changed().is_ok() {
        if Instant::now() >= deadline {
            tracing::warn!("the agent did not stop before the Windows session ended");
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_TIMER if wp == PROMPT_ARM_TIMER => {
            // SAFETY: the prompt window and its own child buttons.
            unsafe {
                KillTimer(hwnd, PROMPT_ARM_TIMER);
                for id in [ID_TRUST_DENY, ID_TRUST_ALLOW] {
                    EnableWindow(GetDlgItem(hwnd, id as i32), 1);
                }
                SetFocus(GetDlgItem(hwnd, ID_TRUST_DENY as i32));
            }
            0
        }
        WM_TIMER => {
            let quit = with_ui(|ui| match ui.ctx.view.has_changed() {
                Ok(true) => {
                    let v = ui.ctx.view.borrow_and_update().clone();
                    ui.apply(v);
                    false
                }
                Ok(false) => false,
                // The agent stopped.
                Err(_) => true,
            });
            if quit == Some(true) {
                // SAFETY: our own window.
                unsafe { DestroyWindow(hwnd) };
            }
            0
        }
        WM_TRAY if lp as u32 == NIN_BALLOONUSERCLICK => {
            if let Some((true, main)) = with_ui(|ui| (ui.balloon_opens_settings, ui.hwnd))
                && !open_settings(main)
            {
                with_ui(|ui| ui.no_client());
            }
            0
        }
        WM_TRAY if matches!(lp as u32, WM_RBUTTONUP | WM_LBUTTONUP) => {
            let Some((menu, main)) = with_ui(|ui| (ui.menu(), ui.hwnd)) else {
                return 0;
            };
            let mut pt = POINT { x: 0, y: 0 };
            // SAFETY: valid menu and window; the usual tray-menu sequence
            // (foreground first so the menu closes when clicking away).
            let cmd = unsafe {
                GetCursorPos(&mut pt);
                SetForegroundWindow(main);
                let cmd = TrackPopupMenu(
                    menu,
                    TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY,
                    pt.x,
                    pt.y,
                    0,
                    main,
                    std::ptr::null(),
                );
                PostMessageW(main, WM_NULL, 0, 0);
                DestroyMenu(menu);
                cmd
            };
            if cmd > 0 {
                with_ui(|ui| ui.command(cmd as u32));
            }
            0
        }
        WM_COMMAND if (wp & 0xFFFF) as u32 == ID_BUTTON => {
            with_ui(|ui| ui.command(ID_BUTTON));
            0
        }
        WM_COMMAND if matches!((wp & 0xFFFF) as u32, ID_TRUST_ALLOW | ID_TRUST_DENY) => {
            let allow = (wp & 0xFFFF) as u32 == ID_TRUST_ALLOW;
            with_ui(|ui| ui.answer(hwnd, allow));
            0
        }
        // Closing the prompt denies; any other window closes as usual.
        WM_CLOSE
            if with_ui(|ui| ui.prompt.as_ref().is_some_and(|(_, h)| *h == hwnd)) == Some(true) =>
        {
            with_ui(|ui| ui.answer(hwnd, false));
            0
        }
        // `wp` is 0 when the shutdown was cancelled.
        WM_ENDSESSION => {
            if wp != 0 {
                end_session();
            }
            0
        }
        WM_DESTROY => {
            let main = with_ui(|ui| {
                if ui.hwnd == hwnd {
                    let nid = ui.nid();
                    // SAFETY: removes the icon this window added.
                    unsafe { Shell_NotifyIconW(NIM_DELETE, &nid) };
                    true
                } else {
                    false
                }
            });
            if main == Some(true) {
                // SAFETY: ends this thread's message loop.
                unsafe { PostQuitMessage(0) };
            }
            0
        }
        _ => {
            // Explorer restarted: add the icon again.
            let again = with_ui(|ui| {
                if msg == ui.taskbar_created && ui.taskbar_created != 0 {
                    ui.tray(true);
                }
            });
            let _ = again;
            // SAFETY: default handling for everything else.
            unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
        }
    }
}

/// The trust prompt: the question, then "Deny" (first, the safe choice)
/// and "Allow". `None` if it cannot be created.
fn prompt_window(t: &shell::PromptTexts) -> Option<HWND> {
    let class = wide(PROMPT_CLASS);
    let (title, body) = (wide(&t.title), wide(&t.body));
    let (allow, deny) = (wide(&t.allow), wide(&t.deny));
    let (button_class, static_class) = (wide("BUTTON"), wide("STATIC"));
    // SAFETY: Win32 window creation with a registered class and
    // NUL-terminated strings; the handle is checked below.
    unsafe {
        let inst = GetModuleHandleW(std::ptr::null());
        let x = (GetSystemMetrics(SM_CXSCREEN) - PROMPT_W) / 2;
        let y = (GetSystemMetrics(SM_CYSCREEN) - PROMPT_H) / 3;
        let hwnd = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
            class.as_ptr(),
            title.as_ptr(),
            WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_BORDER,
            x.max(0),
            y.max(0),
            PROMPT_W,
            PROMPT_H,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            inst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            return None;
        }
        let font = GetStockObject(DEFAULT_GUI_FONT);
        let label = CreateWindowExW(
            0,
            static_class.as_ptr(),
            body.as_ptr(),
            WS_CHILD | WS_VISIBLE,
            16,
            14,
            PROMPT_W - 40,
            PROMPT_H - 100,
            hwnd,
            std::ptr::null_mut(),
            inst,
            std::ptr::null(),
        );
        SendMessageW(label, WM_SETFONT, font as usize, 1);
        for (i, (id, text)) in [(ID_TRUST_DENY, &deny), (ID_TRUST_ALLOW, &allow)]
            .into_iter()
            .enumerate()
        {
            let b = CreateWindowExW(
                0,
                button_class.as_ptr(),
                text.as_ptr(),
                // Disabled until armed; "Deny" is the default button.
                WS_CHILD
                    | WS_VISIBLE
                    | WS_DISABLED
                    | if id == ID_TRUST_DENY {
                        BS_DEFPUSHBUTTON
                    } else {
                        BS_PUSHBUTTON
                    } as u32,
                PROMPT_W - 236 + 112 * i as i32,
                PROMPT_H - 78,
                100,
                28,
                hwnd,
                id as usize as HMENU,
                inst,
                std::ptr::null(),
            );
            SendMessageW(b, WM_SETFONT, font as usize, 1);
        }
        // Not in the picture the controller sees.
        SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE);
        ShowWindow(hwnd, SW_SHOWNORMAL);
        SetForegroundWindow(hwnd);
        SetTimer(hwnd, PROMPT_ARM_TIMER, PROMPT_ARM_MS, None);
        Some(hwnd)
    }
}

fn register(class: &[u16]) {
    // SAFETY: WNDCLASSW is plain data; the class name outlives the call
    // (it is a static-lifetime vector held by the caller during `run`).
    unsafe {
        let mut wc: WNDCLASSW = std::mem::zeroed();
        wc.lpfnWndProc = Some(wnd_proc);
        wc.hInstance = GetModuleHandleW(std::ptr::null());
        wc.lpszClassName = class.as_ptr();
        wc.hCursor = LoadCursorW(std::ptr::null_mut(), IDC_ARROW);
        // COLOR_WINDOW + 1, the standard background brush.
        wc.hbrBackground = 6 as _;
        RegisterClassW(&wc);
    }
}

/// Runs the shell until the user quits or the agent stops.
pub fn run(ctx: UiContext) {
    let main_class = wide("RapportAgentTray");
    let ind_class = wide("RapportAgentIndicator");
    let prompt_class = wide(PROMPT_CLASS);
    register(&main_class);
    register(&ind_class);
    register(&prompt_class);
    let title = wide("Rapport");
    let empty = wide("");
    let button_class = wide("BUTTON");
    let static_class = wide("STATIC");
    // SAFETY: Win32 window creation with registered classes and
    // NUL-terminated strings; handles are checked before use below.
    let (hwnd, indicator, label, button, small) = unsafe {
        let inst = GetModuleHandleW(std::ptr::null());
        let hwnd = CreateWindowExW(
            0,
            main_class.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            inst,
            std::ptr::null(),
        );
        let x = (GetSystemMetrics(SM_CXSCREEN) - INDICATOR_W) / 2;
        let indicator = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
            ind_class.as_ptr(),
            title.as_ptr(),
            WS_POPUP | WS_BORDER,
            x.max(0),
            0,
            INDICATOR_W,
            INDICATOR_H,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            inst,
            std::ptr::null(),
        );
        let label = CreateWindowExW(
            0,
            static_class.as_ptr(),
            empty.as_ptr(),
            WS_CHILD | WS_VISIBLE,
            12,
            13,
            INDICATOR_W - 130,
            20,
            indicator,
            std::ptr::null_mut(),
            inst,
            std::ptr::null(),
        );
        let button = CreateWindowExW(
            0,
            button_class.as_ptr(),
            empty.as_ptr(),
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON as u32,
            INDICATOR_W - 108,
            7,
            96,
            28,
            indicator,
            ID_BUTTON as usize as HMENU,
            inst,
            std::ptr::null(),
        );
        let font = GetStockObject(DEFAULT_GUI_FONT);
        SendMessageW(label, WM_SETFONT, font as usize, 1);
        SendMessageW(button, WM_SETFONT, font as usize, 1);
        // Keep the indicator out of the picture sent to the controller.
        SetWindowDisplayAffinity(indicator, WDA_EXCLUDEFROMCAPTURE);
        (
            hwnd,
            indicator,
            label,
            button,
            GetSystemMetrics(SM_CXSMICON),
        )
    };
    if hwnd.is_null() || indicator.is_null() {
        tracing::error!("cannot create the tray window");
        return;
    }
    let icons = [
        circle_icon(small, (0x2E, 0xA0, 0x43), false),
        circle_icon(small, (0x8A, 0x8A, 0x8A), false),
        circle_icon(small, (0xE0, 0x5A, 0x1E), true),
    ];
    let tc = wide("TaskbarCreated");
    // SAFETY: NUL-terminated name.
    let taskbar_created = unsafe { RegisterWindowMessageW(tc.as_ptr()) };
    let view = ctx.view.borrow().clone();
    let texts = shell::texts(&ctx.localizer, &view);
    let w = wide(&texts.indicator_button);
    // SAFETY: valid button handle.
    unsafe { SetWindowTextW(button, w.as_ptr()) };
    let ui = Ui {
        ctx,
        hwnd,
        indicator,
        label,
        icons,
        view: View::default(),
        texts,
        shown_notice: 0,
        balloon_opens_settings: false,
        taskbar_created,
        prompt: None,
    };
    ui.tray(true);
    UI.with(|cell| *cell.borrow_mut() = Some(ui));
    with_ui(|ui| ui.apply(view));
    // SAFETY: standard message loop on this thread's windows.
    unsafe {
        SetTimer(hwnd, TIMER_ID, TIMER_MS, None);
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        KillTimer(hwnd, TIMER_ID);
    }
    if let Some(ui) = UI.with(|cell| cell.borrow_mut().take()) {
        // SAFETY: windows and icons created above; destroyed once.
        unsafe {
            if let Some((_, hwnd)) = ui.prompt {
                DestroyWindow(hwnd);
            }
            DestroyWindow(ui.indicator);
            for i in ui.icons {
                DestroyIcon(i);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::sync::{mpsc, watch};
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::WindowsAndMessaging::EnumThreadWindows;

    use super::*;

    unsafe extern "system" fn collect(hwnd: HWND, out: LPARAM) -> i32 {
        // SAFETY: `out` is the vector passed by `windows_of`.
        unsafe { (*(out as *mut Vec<usize>)).push(hwnd as usize) };
        1
    }

    /// Only this test's windows: an installed agent may be running too.
    fn windows_of(thread: u32) -> Vec<usize> {
        let mut v: Vec<usize> = Vec::new();
        // SAFETY: `collect` only uses the vector during the call.
        unsafe { EnumThreadWindows(thread, Some(collect), &raw mut v as LPARAM) };
        v
    }

    #[test]
    fn end_of_the_windows_session_waits_for_the_agent() {
        let (commands, mut rx) = mpsc::unbounded_channel();
        let (view_tx, view) = watch::channel(View::default());
        let stopped = Arc::new(AtomicBool::new(false));
        // SAFETY: no preconditions.
        let ui_thread = unsafe { GetCurrentThreadId() };

        let agent_stopped = stopped.clone();
        let agent = std::thread::spawn(move || {
            let first = rx.blocking_recv();
            std::thread::sleep(Duration::from_millis(300));
            agent_stopped.store(true, Ordering::SeqCst);
            drop(view_tx);
            first
        });
        let system = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            // The tray window and the indicator.
            while windows_of(ui_thread).len() < 2 {
                assert!(Instant::now() < deadline, "no windows");
                std::thread::sleep(Duration::from_millis(20));
            }
            let windows = windows_of(ui_thread);
            let send = |wp: WPARAM| {
                for w in &windows {
                    // SAFETY: a plain message; a closed window ignores it.
                    unsafe { SendMessageW(*w as HWND, WM_ENDSESSION, wp, 0) };
                }
            };
            // Cancelled: nothing happens.
            send(0);
            std::thread::sleep(Duration::from_millis(400));
            let early = stopped.load(Ordering::SeqCst);
            send(1);
            (early, stopped.load(Ordering::SeqCst))
        });
        run(UiContext {
            commands,
            view,
            localizer: rapport_i18n::Localizer::new("en"),
            logs_dir: Default::default(),
            config_file: Default::default(),
            autostart: false,
            manages_autostart: false,
        });
        assert_eq!(agent.join().unwrap(), Some(ShellCommand::SessionEnding));
        assert_eq!(system.join().unwrap(), (false, true));
    }
}
