//! Native video window (Windows): a child window of the Tauri window that
//! sits above the WebView and receives keyboard and mouse input directly.
//! The web toolbar stays visible because its rectangle is cut out of this
//! window's region (ADR 0002, milestones 1.7).
//!
//! While the video window has keyboard focus (and the session may send
//! input), a low-level keyboard hook takes every key before Windows does, so
//! Win, Alt+Tab, Ctrl+Esc and similar shortcuts reach the remote computer
//! instead of acting locally. Ctrl+Alt+Home gives the keyboard back.
//!
//! Everything except `render_loop` runs on the main (UI) thread.

use crate::commands::Rect;
use crate::session::{Stats, ToNet, ToRender, VideoSize};
use rapport_decoder::windows::{MfDecoder, Presenter, create_device};
use rapport_input::MouseButton;
use rapport_input::keymap::{pc_to_hid, special};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};
use tokio::sync::mpsc;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CombineRgn, CreateBitmap, CreateDIBSection,
    CreateRectRgn, DIB_RGB_COLORS, DeleteObject, HGDIOBJ, RGN_DIFF, SetWindowRgn,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetFocus, ReleaseCapture, SetCapture, SetFocus, VK_HOME, VK_NUMLOCK, VK_PAUSE,
};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::w;

pub struct CursorShape {
    pub id: u32,
    pub width: u32,
    pub height: u32,
    pub hotspot: (u32, u32),
    pub rgba: Vec<u8>,
}

struct VideoWindow {
    hwnd: HWND,
    net: mpsc::UnboundedSender<ToNet>,
    view_only: bool,
    size: VideoSize,
    overlay: Vec<Rect>,
    cursors: HashMap<u32, HCURSOR>,
    cursor: Option<HCURSOR>,
    cursor_hidden: bool,
    buttons_down: u32,
}

/// State used by the keyboard hook. Kept apart from `VIDEO` so the hook,
/// which Windows may call while the UI thread is inside another call, never
/// needs that borrow.
struct Hook {
    handle: HHOOK,
    video: HWND,
    parent: HWND,
    net: mpsc::UnboundedSender<ToNet>,
    /// HID usages currently held down (to drop local auto-repeat and to
    /// detect the release shortcut).
    pressed: HashSet<u32>,
}

thread_local! {
    static VIDEO: RefCell<Option<VideoWindow>> = const { RefCell::new(None) };
    static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    /// Set while the hook is giving focus away, so WM_SETFOCUS on the way
    /// does not reinstall it.
    static RELEASING: Cell<bool> = const { Cell::new(false) };
}

/// HID usages of the modifier keys (keyboard page 0x07).
mod hid {
    pub const LEFT_CTRL: u32 = 0xE0;
    pub const LEFT_ALT: u32 = 0xE2;
    pub const RIGHT_CTRL: u32 = 0xE4;
    pub const RIGHT_ALT: u32 = 0xE6;
    pub const NUM_LOCK: u32 = 0x53;
}

fn with_video<R>(f: impl FnOnce(&mut VideoWindow) -> R) -> Option<R> {
    VIDEO.with(|v| v.borrow_mut().as_mut().map(f))
}

fn hwnd_from(raw: isize) -> HWND {
    HWND(raw as *mut core::ffi::c_void)
}

fn client_size(hwnd: HWND) -> (i32, i32) {
    let mut r = RECT::default();
    // SAFETY: out-pointer to a local.
    let _ = unsafe { GetClientRect(hwnd, &mut r) };
    ((r.right - r.left).max(1), (r.bottom - r.top).max(1))
}

/// Creates the video window covering the parent's client area.
/// Returns its handle as an integer so it can cross threads.
pub fn create(
    parent: isize,
    net: mpsc::UnboundedSender<ToNet>,
    view_only: bool,
    size: VideoSize,
) -> windows::core::Result<isize> {
    destroy();
    let parent = hwnd_from(parent);
    // SAFETY: plain Win32 window creation on the UI thread; the class is
    // registered once (a second registration fails harmlessly).
    let hwnd = unsafe {
        let inst = GetModuleHandleW(None)?;
        let class = w!("RapportVideo");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: inst.into(),
            lpszClassName: class,
            hCursor: LoadCursorW(None, IDC_ARROW)?,
            ..Default::default()
        };
        RegisterClassW(&wc);
        let (w, h) = client_size(parent);
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            class,
            w!(""),
            WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
            0,
            0,
            w,
            h,
            Some(parent),
            None,
            Some(inst.into()),
            None,
        )?;
        // Above the WebView in the sibling z-order.
        let _ = SetWindowPos(hwnd, Some(HWND_TOP), 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
        hwnd
    };
    VIDEO.with(|v| {
        *v.borrow_mut() = Some(VideoWindow {
            hwnd,
            net,
            view_only,
            size,
            overlay: Vec::new(),
            cursors: HashMap::new(),
            cursor: None,
            cursor_hidden: false,
            buttons_down: 0,
        })
    });
    focus();
    Ok(hwnd.0 as isize)
}

pub fn destroy() {
    uninstall_hook();
    if let Some(v) = VIDEO.with(|v| v.borrow_mut().take()) {
        // SAFETY: destroying our own window and cursors on the UI thread.
        unsafe {
            let _ = DestroyWindow(v.hwnd);
            for c in v.cursors.into_values() {
                let _ = DestroyCursor(c);
            }
        }
    }
}

/// Keeps the video window the size of the parent's client area.
pub fn fit_to_parent() {
    with_video(|v| {
        // SAFETY: querying and moving our own child window.
        unsafe {
            let Ok(parent) = GetParent(v.hwnd) else {
                return;
            };
            let (w, h) = client_size(parent);
            let _ = SetWindowPos(v.hwnd, Some(HWND_TOP), 0, 0, w, h, SWP_NOACTIVATE);
        }
        apply_region(v);
    });
}

pub fn set_overlay(rects: &[Rect]) {
    with_video(|v| {
        v.overlay = rects.to_vec();
        apply_region(v);
    });
}

/// Region = whole client area minus the overlay rectangles.
fn apply_region(v: &VideoWindow) {
    let (w, h) = client_size(v.hwnd);
    // SAFETY: GDI region objects we create; ownership of `rgn` passes to
    // the system on a successful SetWindowRgn, the holes are deleted here.
    unsafe {
        let rgn = CreateRectRgn(0, 0, w, h);
        for r in &v.overlay {
            let hole = CreateRectRgn(r.x, r.y, r.x + r.width, r.y + r.height);
            CombineRgn(Some(rgn), Some(rgn), Some(hole), RGN_DIFF);
            let _ = DeleteObject(HGDIOBJ(hole.0));
        }
        if SetWindowRgn(v.hwnd, Some(rgn), true) == 0 {
            let _ = DeleteObject(HGDIOBJ(rgn.0));
        }
    }
}

pub fn focus() {
    // Not inside `with_video`: SetFocus sends WM_SETFOCUS synchronously.
    if let Some(hwnd) = with_video(|v| v.hwnd) {
        // SAFETY: focusing our own window on the UI thread.
        unsafe {
            let _ = SetFocus(Some(hwnd));
        }
    }
}

fn install_hook() {
    if RELEASING.with(Cell::get) || HOOK.with(|h| h.borrow().is_some()) {
        return;
    }
    let Some((video, net, view_only)) = with_video(|v| (v.hwnd, v.net.clone(), v.view_only)) else {
        return;
    };
    if view_only {
        return; // keys stay local when nothing is sent
    }
    // SAFETY: installs a low-level hook implemented in this module; it runs
    // on this (UI) thread, which pumps messages. Removed in uninstall_hook.
    unsafe {
        let Ok(parent) = GetParent(video) else { return };
        let Ok(inst) = GetModuleHandleW(None) else {
            return;
        };
        match SetWindowsHookExW(WH_KEYBOARD_LL, Some(hook_proc), Some(inst.into()), 0) {
            Ok(handle) => {
                HOOK.with(|h| {
                    *h.borrow_mut() = Some(Hook {
                        handle,
                        video,
                        parent,
                        net,
                        pressed: HashSet::new(),
                    })
                });
                tracing::debug!("keyboard hook installed");
            }
            Err(e) => tracing::warn!("keyboard hook not installed: {e}"),
        }
    }
}

fn uninstall_hook() {
    if let Some(h) = HOOK.with(|h| h.borrow_mut().take()) {
        // SAFETY: removing the hook we installed.
        unsafe {
            let _ = UnhookWindowsHookEx(h.handle);
        }
        tracing::debug!("keyboard hook removed");
    }
}

/// Maps a scancode (+ extended flag) and virtual key to a HID usage.
fn key_to_hid(scan: u8, extended: bool, vk: u16) -> Option<u32> {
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
        if handle_key(kb, wp.0 as u32) == Some(true) {
            return LRESULT(1);
        }
    }
    // SAFETY: passing the event on to the next hook.
    unsafe { CallNextHookEx(None, code, wp, lp) }
}

/// Returns `Some(true)` to swallow the event, `None`/`Some(false)` to pass it.
fn handle_key(kb: &KBDLLHOOKSTRUCT, msg: u32) -> Option<bool> {
    // Synthetic input (on-screen keyboard, automation) keeps its normal
    // path and reaches the window as WM_KEYDOWN.
    if kb.flags.0 & LLKHF_INJECTED.0 != 0 {
        tracing::debug!("hook: injected event passed on");
        return None;
    }
    let down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
    let release = HOOK.with(|h| {
        let Ok(mut guard) = h.try_borrow_mut() else {
            tracing::debug!("hook: state busy, event passed on");
            return None;
        };
        let Some(hook) = guard.as_mut() else {
            tracing::debug!("hook: called while not installed");
            return None;
        };
        // SAFETY: GetFocus reads this thread's focus window.
        let focus = unsafe { GetFocus() };
        if focus != hook.video {
            tracing::debug!(
                "hook: focus {:?} is not the video {:?}, event passed on",
                focus.0,
                hook.video.0
            );
            return None;
        }
        let vk = kb.vkCode as u16;
        let hid = key_to_hid(
            (kb.scanCode & 0xFF) as u8,
            kb.flags.0 & LLKHF_EXTENDED.0 != 0,
            vk,
        );
        let action = classify(&mut hook.pressed, hid, vk, down);
        // Never log which key (session content, AGENTS.md section 6).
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
            HookAction::Pass => Some((false, None)),
            HookAction::Drop => Some((true, None)),
            HookAction::Send(hid, down) => {
                let _ = hook.net.send(ToNet::Key { hid, down });
                Some((true, None))
            }
            HookAction::Release => {
                hook.pressed.clear();
                let _ = hook.net.send(ToNet::ReleaseAll);
                Some((true, Some(hook.parent)))
            }
        }
    })?;
    if let (_, Some(parent)) = release {
        // Outside the HOOK borrow: moving focus sends messages.
        uninstall_hook();
        RELEASING.with(|r| r.set(true));
        // SAFETY: focusing the parent (Tauri) window; it hands focus to
        // the WebView, so keys act locally until the video is clicked.
        unsafe {
            let _ = SetFocus(Some(parent));
        }
        RELEASING.with(|r| r.set(false));
        tracing::info!("keyboard released to this computer (Ctrl+Alt+Home)");
    }
    Some(release.0)
}

pub fn add_cursor(shape: &CursorShape) {
    if let Some(c) = make_cursor(shape.width, shape.height, shape.hotspot, &shape.rgba) {
        with_video(|v| {
            if let Some(old) = v.cursors.insert(shape.id, c) {
                // SAFETY: a cursor we created and no longer reference.
                unsafe {
                    let _ = DestroyCursor(old);
                }
            }
        });
    }
}

pub fn set_cursor(id: u32, visible: bool) {
    with_video(|v| {
        v.cursor_hidden = !visible;
        if let Some(c) = v.cursors.get(&id) {
            v.cursor = Some(*c);
        }
    });
}

/// Decodes and presents video until the network task drops its sender.
pub fn render_loop(
    hwnd: isize,
    rx: std::sync::mpsc::Receiver<ToRender>,
    net: mpsc::UnboundedSender<ToNet>,
    size: VideoSize,
    app: AppHandle,
) {
    if let Err(e) = render(hwnd_from(hwnd), &rx, &net, &size, &app) {
        tracing::error!("render: {e}");
    }
}

fn render(
    hwnd: HWND,
    rx: &std::sync::mpsc::Receiver<ToRender>,
    net: &mpsc::UnboundedSender<ToNet>,
    size: &VideoSize,
    app: &AppHandle,
) -> Result<(), Box<dyn std::error::Error>> {
    let device = create_device()?;
    let mut presenter = Presenter::new(&device, hwnd)?;
    let mut decoder: Option<MfDecoder> = None;
    let mut hint = (1920u32, 1080u32);
    let mut frame_id = 0u64;
    let mut frames = 0u32;
    let mut rtt = None;
    let mut last_stats = Instant::now();
    let mut last_kf_request = Instant::now() - Duration::from_secs(1);
    let mut waiting_key = true;
    loop {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(ToRender::Video(data)) => {
                if waiting_key && !has_idr(&data) {
                    continue;
                }
                waiting_key = false;
                if decoder.is_none() {
                    decoder = Some(MfDecoder::new(&device, hint.0, hint.1)?);
                }
                let Some(dec) = decoder.as_mut() else {
                    continue;
                };
                match dec.decode(&data, frame_id) {
                    Ok(out) => {
                        let s = dec.video_size().unwrap_or(hint);
                        size.set(s);
                        for f in out {
                            presenter.present(&f, s, false)?;
                            frames += 1;
                        }
                    }
                    Err(e) => {
                        tracing::warn!("decode: {e}");
                        waiting_key = true;
                        if last_kf_request.elapsed() > Duration::from_millis(500) {
                            last_kf_request = Instant::now();
                            let _ = net.send(ToNet::RequestKeyframe);
                        }
                    }
                }
                frame_id += 1;
            }
            Ok(ToRender::StreamHint(w, h)) => {
                hint = (w, h);
                size.set(hint);
            }
            Ok(ToRender::Rtt(r)) => rtt = r,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
        }
        if last_stats.elapsed() >= Duration::from_secs(1) {
            let (width, height) = size.get();
            let _ = app.emit(
                "stats",
                Stats {
                    width,
                    height,
                    fps: f64::from(frames) / last_stats.elapsed().as_secs_f64(),
                    rtt_ms: rtt.map(|r: Duration| r.as_millis() as u64),
                    hardware_decode: decoder.as_ref().is_some_and(MfDecoder::is_hardware),
                },
            );
            frames = 0;
            last_stats = Instant::now();
        }
    }
}

/// True if the access unit contains an IDR slice (NAL type 5).
fn has_idr(au: &[u8]) -> bool {
    let mut i = 0;
    while i + 3 < au.len() {
        if au[i] == 0 && au[i + 1] == 0 && au[i + 2] == 1 {
            if au[i + 3] & 0x1f == 5 {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

fn send(msg: ToNet) {
    with_video(|v| {
        if !v.view_only || matches!(msg, ToNet::RequestKeyframe | ToNet::Hangup) {
            let _ = v.net.send(msg);
        }
    });
}

fn mouse_point(lp: LPARAM) -> (i32, i32) {
    let v = lp.0 as u32;
    (
        i32::from((v & 0xFFFF) as u16 as i16),
        i32::from((v >> 16) as u16 as i16),
    )
}

extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_KEYDOWN | WM_KEYUP | WM_SYSKEYDOWN | WM_SYSKEYUP => {
            let down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
            let l = lp.0 as u32;
            if down && (l >> 30) & 1 == 1 {
                return LRESULT(0); // auto-repeat: the remote OS repeats itself
            }
            let scan = ((l >> 16) & 0xFF) as u8;
            let extended = (l >> 24) & 1 == 1;
            let vk = (wp.0 & 0xFFFF) as u16;
            if let Some(hid) = key_to_hid(scan, extended, vk) {
                send(ToNet::Key { hid, down });
            }
            // Swallowed so Alt/F10 do not open a local menu and Alt+F4 does
            // not close the client: the keys belong to the remote computer.
            LRESULT(0)
        }
        WM_MOUSEMOVE => {
            let (x, y) = mouse_point(lp);
            let video = with_video(|v| v.size.get()).unwrap_or((1920, 1080));
            let (w, h) = client_size(hwnd);
            if x >= 0
                && y >= 0
                && let Some((nx, ny)) = rapport_decoder::window_to_normalized(
                    video,
                    (w as u32, h as u32),
                    x as u32,
                    y as u32,
                )
            {
                send(ToNet::Move { x: nx, y: ny });
            }
            LRESULT(0)
        }
        WM_LBUTTONDOWN | WM_LBUTTONUP | WM_RBUTTONDOWN | WM_RBUTTONUP | WM_MBUTTONDOWN
        | WM_MBUTTONUP | WM_XBUTTONDOWN | WM_XBUTTONUP => {
            let (button, down) = match msg {
                WM_LBUTTONDOWN => (MouseButton::Left, true),
                WM_LBUTTONUP => (MouseButton::Left, false),
                WM_RBUTTONDOWN => (MouseButton::Right, true),
                WM_RBUTTONUP => (MouseButton::Right, false),
                WM_MBUTTONDOWN => (MouseButton::Middle, true),
                WM_MBUTTONUP => (MouseButton::Middle, false),
                _ => {
                    let b = if (wp.0 >> 16) & 0xFFFF == 1 {
                        MouseButton::Back
                    } else {
                        MouseButton::Forward
                    };
                    (b, msg == WM_XBUTTONDOWN)
                }
            };
            if down {
                // SAFETY: focusing our own window so keys go to the remote
                // side. Outside `with_video`: this sends WM_SETFOCUS.
                unsafe {
                    let _ = SetFocus(Some(hwnd));
                }
            }
            with_video(|v| {
                if down {
                    v.buttons_down += 1;
                    // SAFETY: capturing our own window so drags keep reporting.
                    unsafe {
                        let _ = SetCapture(hwnd);
                    }
                } else {
                    v.buttons_down = v.buttons_down.saturating_sub(1);
                    if v.buttons_down == 0 {
                        // SAFETY: releasing our own capture.
                        unsafe {
                            let _ = ReleaseCapture();
                        }
                    }
                }
            });
            send(ToNet::Button { button, down });
            LRESULT(if matches!(msg, WM_XBUTTONDOWN | WM_XBUTTONUP) {
                1
            } else {
                0
            })
        }
        WM_MOUSEWHEEL | WM_MOUSEHWHEEL => {
            let delta = i32::from(((wp.0 >> 16) & 0xFFFF) as u16 as i16);
            if msg == WM_MOUSEWHEEL {
                send(ToNet::Wheel { dx: 0, dy: delta });
            } else {
                send(ToNet::Wheel { dx: delta, dy: 0 });
            }
            LRESULT(0)
        }
        WM_SETFOCUS => {
            install_hook();
            LRESULT(0)
        }
        WM_KILLFOCUS => {
            uninstall_hook();
            // Keys held while focus moves away would stay down remotely.
            send(ToNet::ReleaseAll);
            with_video(|v| v.buttons_down = 0);
            LRESULT(0)
        }
        WM_SETCURSOR if (lp.0 as u32 & 0xFFFF) == HTCLIENT => {
            let cur = with_video(|v| (v.cursor_hidden, v.cursor)).unwrap_or((false, None));
            // SAFETY: setting the cursor shape for our client area.
            unsafe {
                match cur {
                    (true, _) => {
                        SetCursor(None);
                    }
                    (false, Some(c)) => {
                        SetCursor(Some(c));
                    }
                    (false, None) => {
                        if let Ok(arrow) = LoadCursorW(None, IDC_ARROW) {
                            SetCursor(Some(arrow));
                        }
                    }
                }
            }
            LRESULT(1)
        }
        // Nothing to paint with GDI: the swap chain covers the window.
        WM_ERASEBKGND => LRESULT(1),
        // SAFETY: default processing for everything else.
        _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}

/// Builds a Windows cursor from straight RGBA pixels.
fn make_cursor(width: u32, height: u32, hotspot: (u32, u32), rgba: &[u8]) -> Option<HCURSOR> {
    if width == 0 || height == 0 || rgba.len() != (width * height * 4) as usize {
        return None;
    }
    let (w, h) = (i32::try_from(width).ok()?, i32::try_from(height).ok()?);
    // SAFETY: a top-down 32-bit DIB section of exactly width*height pixels
    // is created and filled; GDI objects are deleted after CreateIconIndirect
    // copied them.
    unsafe {
        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
        let color = CreateDIBSection(None, &bmi, DIB_RGB_COLORS, &mut bits, None, 0).ok()?;
        if bits.is_null() {
            let _ = DeleteObject(HGDIOBJ(color.0));
            return None;
        }
        let dst = std::slice::from_raw_parts_mut(bits as *mut u8, rgba.len());
        for (d, s) in dst
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(rgba.as_chunks::<4>().0)
        {
            d.copy_from_slice(&[s[2], s[1], s[0], s[3]]);
        }
        let mask = CreateBitmap(w, h, 1, 1, None);
        let info = ICONINFO {
            fIcon: false.into(),
            xHotspot: hotspot.0,
            yHotspot: hotspot.1,
            hbmMask: mask,
            hbmColor: color,
        };
        let icon = CreateIconIndirect(&info).ok();
        let _ = DeleteObject(HGDIOBJ(color.0));
        let _ = DeleteObject(HGDIOBJ(mask.0));
        icon.map(|i| HCURSOR(i.0))
    }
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
