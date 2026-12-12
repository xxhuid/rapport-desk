//! Native video window (Windows): a child window of the Tauri window that
//! sits above the WebView and receives keyboard and mouse input directly.
//! The web toolbar stays visible because its rectangle is cut out of this
//! window's region (ADR 0002, milestones 1.7).
//!
//! While the window has keyboard focus, `keyboard` captures system
//! shortcuts for the remote computer.
//!
//! One window per session (`docs/stage2-client-design.md` §8.1): the
//! windows are kept by session ID, and the window procedure finds its
//! session from its own handle. Stage 2 shows one session at a time; with
//! several, each would get a top-level window, with no change here.
//!
//! Everything except `render_loop` runs on the main (UI) thread.

use crate::commands::{Rect, session_hex};
use crate::keyboard::{self, WM_RELEASE_KEYBOARD};
use crate::session::{STATS_EVENT, Stats, ToNet, ToRender, VideoSize};
use rapport_crypto::SessionId;
use rapport_decoder::windows::{MfDecoder, Presenter, create_device};
use rapport_input::MouseButton;
use std::cell::RefCell;
use std::collections::HashMap;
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
    GetAsyncKeyState, GetFocus, ReleaseCapture, SetCapture, SetFocus, VK_LBUTTON, VK_RBUTTON,
};
use windows::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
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
    session: SessionId,
    hwnd: HWND,
    net: mpsc::UnboundedSender<ToNet>,
    view_only: bool,
    size: VideoSize,
    overlay: Vec<Rect>,
    cursors: HashMap<u32, HCURSOR>,
    cursor: Option<HCURSOR>,
    cursor_hidden: bool,
    buttons_down: u32,
    /// Keys go to this session through the process's keyboard hook
    /// (`keyboard::register`). False in view-only mode: keys then stay with
    /// this computer.
    captures: bool,
    /// The keyboard belongs to this computer: set by Ctrl+Alt+Home or a
    /// click on the title bar or frame, cleared by a click on the video.
    /// Kept while the user is in another application, so returning restores
    /// the mode they left in.
    released: bool,
}

#[derive(Default)]
struct Windows {
    by_session: HashMap<SessionId, VideoWindow>,
    /// The session whose video takes the keyboard when the Tauri window is
    /// activated: the one created or focused last.
    current: Option<SessionId>,
}

thread_local! {
    static VIDEOS: RefCell<Windows> = RefCell::new(Windows::default());
}

/// Runs `f` on one session's window. Never call Win32 functions that send
/// messages to our windows (SetFocus, DestroyWindow) inside `f`: the window
/// procedure would find the windows borrowed.
fn with_video<R>(session: SessionId, f: impl FnOnce(&mut VideoWindow) -> R) -> Option<R> {
    VIDEOS.with(|v| v.borrow_mut().by_session.get_mut(&session).map(f))
}

/// As [`with_video`], for the window procedure.
fn with_hwnd<R>(hwnd: HWND, f: impl FnOnce(&mut VideoWindow) -> R) -> Option<R> {
    VIDEOS.with(|v| {
        v.borrow_mut()
            .by_session
            .values_mut()
            .find(|w| w.hwnd == hwnd)
            .map(f)
    })
}

fn session_of(hwnd: HWND) -> Option<SessionId> {
    with_hwnd(hwnd, |v| v.session)
}

fn all_hwnds() -> Vec<HWND> {
    VIDEOS.with(|v| v.borrow().by_session.values().map(|w| w.hwnd).collect())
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

/// Creates the session's video window covering the parent's client area.
/// Returns its handle as an integer so it can cross threads.
pub fn create(
    session: SessionId,
    parent: isize,
    net: mpsc::UnboundedSender<ToNet>,
    view_only: bool,
    size: VideoSize,
) -> windows::core::Result<isize> {
    destroy(session);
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
    // After the window exists: a failed creation leaves nothing registered.
    let captures = !view_only && keyboard::register(session, net.clone());
    VIDEOS.with(|v| {
        let mut v = v.borrow_mut();
        v.by_session.insert(
            session,
            VideoWindow {
                session,
                hwnd,
                net,
                view_only,
                size,
                overlay: Vec::new(),
                cursors: HashMap::new(),
                cursor: None,
                cursor_hidden: false,
                buttons_down: 0,
                captures,
                released: false,
            },
        );
        v.current = Some(session);
    });
    if captures {
        // SAFETY: subclassing our own top-level window; removed in `destroy`
        // with the last window that captures keys. Setting it again only
        // replaces the reference data.
        unsafe {
            if let Ok(parent) = GetParent(hwnd) {
                let _ = SetWindowSubclass(parent, Some(frame_proc), FRAME_SUBCLASS, 0);
            }
        }
    }
    focus(session);
    Ok(hwnd.0 as isize)
}

/// Destroys the session's video window, if it has one.
pub fn destroy(session: SessionId) {
    let Some((v, others_capture)) = VIDEOS.with(|w| {
        let mut w = w.borrow_mut();
        let v = w.by_session.remove(&session)?;
        if w.current == Some(session) {
            w.current = w.by_session.keys().next().copied();
        }
        let others = w.by_session.values().any(|o| o.captures);
        Some((v, others))
    }) else {
        return;
    };
    // Out of the router (and the helper stopped after the last session)
    // before the window the helper posts to goes away.
    if v.captures {
        keyboard::unregister(session);
    }
    // SAFETY: removing our subclass and destroying our own window and
    // cursors on the UI thread.
    unsafe {
        if v.captures
            && !others_capture
            && let Ok(parent) = GetParent(v.hwnd)
        {
            let _ = RemoveWindowSubclass(parent, Some(frame_proc), FRAME_SUBCLASS);
        }
        let _ = DestroyWindow(v.hwnd);
        for c in v.cursors.into_values() {
            let _ = DestroyCursor(c);
        }
    }
}

/// Keeps every video window the size of its parent's client area.
pub fn fit_to_parent() {
    for hwnd in all_hwnds() {
        // SAFETY: querying and moving our own child window.
        unsafe {
            let Ok(parent) = GetParent(hwnd) else {
                continue;
            };
            let (w, h) = client_size(parent);
            let _ = SetWindowPos(hwnd, Some(HWND_TOP), 0, 0, w, h, SWP_NOACTIVATE);
        }
        with_hwnd(hwnd, |v| apply_region(v));
    }
}

pub fn set_overlay(session: SessionId, rects: &[Rect]) {
    with_video(session, |v| {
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

/// Gives the session's video keyboard focus, unless the user released the
/// keyboard.
pub fn focus(session: SessionId) {
    // Not inside `with_video`: SetFocus sends WM_SETFOCUS synchronously.
    if let Some(Some(hwnd)) = with_video(session, |v| (!v.released).then_some(v.hwnd)) {
        // SAFETY: focusing our own window on the UI thread.
        unsafe {
            let _ = SetFocus(Some(hwnd));
        }
    }
}

/// Timer on the video window: give it the keyboard again after focus went
/// elsewhere inside our window (see `schedule_refocus`).
const REFOCUS_TIMER: usize = 1;
const REFOCUS_DELAY_MS: u32 = 120;

/// The Tauri window was activated (taskbar, Alt+Tab, another window
/// closing). The keyboard goes back to where it was when the user left: to
/// the video unless they had given it to this computer. Windows, tao and
/// WebView2 move focus around during activation, so the video takes it once
/// things settle (and after the mouse button is up: an activating click on
/// the title bar releases the keyboard instead, see `frame_proc`).
pub fn window_focused() {
    let Some(current) = VIDEOS.with(|v| v.borrow().current) else {
        return;
    };
    let Some((hwnd, released)) = with_video(current, |v| (v.hwnd, v.released)) else {
        return;
    };
    if released {
        tracing::debug!("window activated: keyboard stays with this computer");
    } else {
        tracing::debug!("window activated: video takes the keyboard");
        schedule_refocus(hwnd);
    }
}

/// Subclass id of `frame_proc` on the Tauri window.
const FRAME_SUBCLASS: usize = 1;

/// Watches the Tauri window's own messages: a mouse button pressed on its
/// title bar or frame (non-client area) gives the keyboard to this computer,
/// like Ctrl+Alt+Home. Everything is passed on unchanged.
extern "system" fn frame_proc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
    _id: usize,
    _data: usize,
) -> LRESULT {
    if matches!(
        msg,
        WM_NCLBUTTONDOWN | WM_NCRBUTTONDOWN | WM_NCMBUTTONDOWN | WM_NCXBUTTONDOWN
    ) {
        keyboard_to_this_computer(hwnd);
    }
    // SAFETY: default processing for a window we subclassed.
    unsafe { DefSubclassProc(hwnd, msg, wp, lp) }
}

/// Every video window of `frame` that captures keys gives the keyboard to
/// this computer.
fn keyboard_to_this_computer(frame: HWND) {
    let released: Vec<HWND> = VIDEOS.with(|v| {
        v.borrow_mut()
            .by_session
            .values_mut()
            .filter(|w| w.captures && !w.released && parent_of(w.hwnd) == Some(frame))
            .map(|w| {
                w.released = true;
                w.hwnd
            })
            .collect()
    });
    if released.is_empty() {
        return;
    }
    tracing::info!("keyboard released to this computer (title bar or frame clicked)");
    // Outside `VIDEOS`: SetFocus sends WM_KILLFOCUS synchronously.
    // SAFETY: querying and focusing windows of this thread.
    unsafe {
        let focused = GetFocus();
        if released.contains(&focused) {
            let _ = SetFocus(Some(frame));
        }
    }
}

fn parent_of(hwnd: HWND) -> Option<HWND> {
    // SAFETY: plain query; sends no message.
    unsafe { GetParent(hwnd) }.ok()
}

fn schedule_refocus(hwnd: HWND) {
    // SAFETY: a timer on our own window; it is destroyed with the window.
    unsafe {
        SetTimer(Some(hwnd), REFOCUS_TIMER, REFOCUS_DELAY_MS, None);
    }
}

fn mouse_button_down() -> bool {
    // SAFETY: plain queries; the high bit means "down now".
    unsafe {
        GetAsyncKeyState(i32::from(VK_LBUTTON.0)) < 0
            || GetAsyncKeyState(i32::from(VK_RBUTTON.0)) < 0
    }
}

/// REFOCUS_TIMER fired: while our window is in front and the user has not
/// released the keyboard, focus belongs to the video. Waits out a held mouse
/// button (title bar drag, frame resize).
fn refocus_due(hwnd: HWND) {
    // SAFETY: plain queries about our own windows.
    let (in_front, has_focus) = unsafe {
        (
            GetForegroundWindow() == GetAncestor(hwnd, GA_ROOT),
            GetFocus() == hwnd,
        )
    };
    let session = with_hwnd(hwnd, |v| (!v.released).then_some(v.session)).flatten();
    if !in_front || has_focus || session.is_none() {
        // SAFETY: stopping our own timer.
        unsafe {
            let _ = KillTimer(Some(hwnd), REFOCUS_TIMER);
        }
        return;
    }
    if mouse_button_down() {
        return; // try again on the next tick
    }
    // SAFETY: stopping our own timer.
    unsafe {
        let _ = KillTimer(Some(hwnd), REFOCUS_TIMER);
    }
    // SAFETY: plain query.
    let from = class_of(unsafe { GetFocus() });
    tracing::debug!("video takes the keyboard back from {from:?}");
    if let Some(session) = session {
        focus(session);
    }
}

pub fn add_cursor(session: SessionId, shape: &CursorShape) {
    if let Some(c) = make_cursor(shape.width, shape.height, shape.hotspot, &shape.rgba) {
        let unused = with_video(session, |v| v.cursors.insert(shape.id, c)).unwrap_or(Some(c));
        if let Some(old) = unused {
            // SAFETY: a cursor we created and no longer reference (replaced,
            // or the session's window is already gone).
            unsafe {
                let _ = DestroyCursor(old);
            }
        }
    }
}

pub fn set_cursor(session: SessionId, id: u32, visible: bool) {
    with_video(session, |v| {
        v.cursor_hidden = !visible;
        if let Some(c) = v.cursors.get(&id) {
            v.cursor = Some(*c);
        }
    });
}

/// Decodes and presents one session's video until its network task drops
/// the sender. Each session has its own render thread, decoder and
/// presenter.
pub fn render_loop(
    session: SessionId,
    hwnd: isize,
    rx: std::sync::mpsc::Receiver<ToRender>,
    net: mpsc::UnboundedSender<ToNet>,
    size: VideoSize,
    app: AppHandle,
) {
    if let Err(e) = render(session, hwnd_from(hwnd), &rx, &net, &size, &app) {
        tracing::error!("render: {e}");
    }
}

fn render(
    session: SessionId,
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
    let mut path = None;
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
            Ok(ToRender::Path(p)) => path = Some(p),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
        }
        if last_stats.elapsed() >= Duration::from_secs(1) {
            let (width, height) = size.get();
            let _ = app.emit(
                STATS_EVENT,
                Stats {
                    session: session_hex(&session),
                    width,
                    height,
                    fps: f64::from(frames) / last_stats.elapsed().as_secs_f64(),
                    rtt_ms: rtt.map(|r: Duration| r.as_millis() as u64),
                    hardware_decode: decoder.as_ref().is_some_and(MfDecoder::is_hardware),
                    path: path.clone(),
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

fn send(hwnd: HWND, msg: ToNet) {
    with_hwnd(hwnd, |v| {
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
            if let Some(hid) = keyboard::key_to_hid(scan, extended, vk) {
                send(hwnd, ToNet::Key { hid, down });
            }
            // Swallowed so Alt/F10 do not open a local menu and Alt+F4 does
            // not close the client: the keys belong to the remote computer.
            LRESULT(0)
        }
        WM_MOUSEMOVE => {
            let (x, y) = mouse_point(lp);
            let video = with_hwnd(hwnd, |v| v.size.get()).unwrap_or((1920, 1080));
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
                send(hwnd, ToNet::Move { x: nx, y: ny });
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
                with_hwnd(hwnd, |v| v.released = false);
                // SAFETY: focusing our own window so keys go to the remote
                // side. Outside `with_video`: this sends WM_SETFOCUS.
                unsafe {
                    let _ = SetFocus(Some(hwnd));
                }
            }
            with_hwnd(hwnd, |v| {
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
            send(hwnd, ToNet::Button { button, down });
            LRESULT(if matches!(msg, WM_XBUTTONDOWN | WM_XBUTTONUP) {
                1
            } else {
                0
            })
        }
        WM_MOUSEWHEEL | WM_MOUSEHWHEEL => {
            let delta = i32::from(((wp.0 >> 16) & 0xFFFF) as u16 as i16);
            if msg == WM_MOUSEWHEEL {
                send(hwnd, ToNet::Wheel { dx: 0, dy: delta });
            } else {
                send(hwnd, ToNet::Wheel { dx: delta, dy: 0 });
            }
            LRESULT(0)
        }
        WM_SETFOCUS => {
            let session = session_of(hwnd);
            if session.is_some() {
                VIDEOS.with(|v| v.borrow_mut().current = session);
            }
            let captures = with_hwnd(hwnd, |v| v.captures).unwrap_or(false);
            let target = session.filter(|_| captures);
            keyboard::set_focus(target.map(|s| (s, hwnd)));
            LRESULT(0)
        }
        WM_RELEASE_KEYBOARD => {
            // Ctrl+Alt+Home: hand focus to the Tauri window (and so the
            // WebView); keys act locally until the video is clicked again.
            // Set first: the focus change below fires the window's focus
            // event, which would otherwise take the keyboard right back.
            with_hwnd(hwnd, |v| v.released = true);
            // SAFETY: querying and focusing windows of this thread.
            unsafe {
                if let Ok(parent) = GetParent(hwnd) {
                    let _ = SetFocus(Some(parent));
                }
            }
            LRESULT(0)
        }
        WM_KILLFOCUS => {
            keyboard::set_focus(None);
            tracing::debug!(
                "video lost focus to {:?}, foreground {:?}",
                class_of(HWND(wp.0 as *mut core::ffi::c_void)),
                // SAFETY: plain query.
                class_of(unsafe { GetForegroundWindow() })
            );
            // Keys held while focus moves away would stay down remotely.
            send(hwnd, ToNet::ReleaseAll);
            with_hwnd(hwnd, |v| v.buttons_down = 0);
            // Focus moved to another window of ours (WebView2 or the frame
            // during activation, a toolbar click): take it back once the
            // mouse is up, or keys would reach neither computer. Toolbar
            // buttons do not change where the keyboard belongs; Ctrl+Alt+Home
            // and title bar clicks set `released` first.
            let to = HWND(wp.0 as *mut core::ffi::c_void);
            // SAFETY: plain queries.
            let inside = !to.0.is_null()
                && unsafe { GetAncestor(to, GA_ROOT) == GetAncestor(hwnd, GA_ROOT) };
            if inside && !with_hwnd(hwnd, |v| v.released).unwrap_or(true) {
                schedule_refocus(hwnd);
            }
            LRESULT(0)
        }
        WM_TIMER if wp.0 == REFOCUS_TIMER => {
            refocus_due(hwnd);
            LRESULT(0)
        }
        WM_SETCURSOR if (lp.0 as u32 & 0xFFFF) == HTCLIENT => {
            let cur = with_hwnd(hwnd, |v| (v.cursor_hidden, v.cursor)).unwrap_or((false, None));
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

/// Window class name, for focus diagnostics (no window titles: they can show
/// document names).
fn class_of(hwnd: HWND) -> String {
    if hwnd.0.is_null() {
        return String::from("none");
    }
    let mut buf = [0u16; 128];
    // SAFETY: the buffer outlives the call and its length is passed.
    let n = unsafe { GetClassNameW(hwnd, &mut buf) };
    String::from_utf16_lossy(&buf[..usize::try_from(n).unwrap_or(0)])
}
