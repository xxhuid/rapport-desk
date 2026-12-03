//! Window, input capture, decode/display, and the network task.

use rapport_decoder::windows::{MfDecoder, Presenter, create_device};
use rapport_input::MouseButton;
use rapport_input::keymap::{pc_to_hid, special};
use rapport_protocol::Channel;
use rapport_protocol::v1::{ErrorCode, NoticeKind, Permission};
use rapport_session::dev_lan;
use rapport_session::{ControllerEvent, ControllerSession};
use rapport_transport::{Event, Peer, Role, TransportConfig, sdp_fingerprint};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS,
    DeleteObject, HGDIOBJ,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    ReleaseCapture, SetCapture, VK_NUMLOCK, VK_PAUSE,
};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{HSTRING, w};

type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// UI thread -> network task.
enum ToNet {
    Key { hid: u32, down: bool },
    Move { x: u32, y: u32 },
    Button { button: MouseButton, down: bool },
    Wheel { dx: i32, dy: i32 },
    ReleaseAll,
    RequestKeyframe,
    Hangup,
}

/// Network task -> UI thread.
enum ToUi {
    Video(Vec<u8>),
    Ready {
        width: u32,
        height: u32,
        permissions: Vec<Permission>,
    },
    CursorShape {
        id: u32,
        width: u32,
        height: u32,
        hotspot: (u32, u32),
        rgba: Vec<u8>,
    },
    Cursor {
        id: u32,
        visible: bool,
    },
    Rtt(Option<Duration>),
    Ended(String),
}

struct Ui {
    net: mpsc::UnboundedSender<ToNet>,
    view_only: bool,
    video: (u32, u32),
    cursors: HashMap<u32, HCURSOR>,
    cursor: Option<HCURSOR>,
    cursor_hidden: bool,
    buttons_down: u32,
}

thread_local! {
    static UI: RefCell<Option<Ui>> = const { RefCell::new(None) };
}

fn with_ui<R>(f: impl FnOnce(&mut Ui) -> R) -> Option<R> {
    UI.with(|u| u.borrow_mut().as_mut().map(f))
}

fn init_process() {
    // SAFETY: plain Win32 calls; same setup as the agent (ADR 0001).
    unsafe {
        use windows_sys::Win32::System::Threading::{
            GetCurrentProcess, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION, PROCESS_POWER_THROTTLING_STATE,
            ProcessPowerThrottling, SetProcessInformation,
        };
        let state = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
            StateMask: 0,
        };
        SetProcessInformation(
            GetCurrentProcess(),
            ProcessPowerThrottling,
            (&raw const state).cast(),
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        );
        windows_sys::Win32::Media::timeBeginPeriod(1);
        let _ = windows::Win32::UI::HiDpi::SetProcessDpiAwarenessContext(
            windows::Win32::UI::HiDpi::DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
        );
    }
}

pub fn run(args: Vec<String>) -> Res<()> {
    let mut host = None;
    let mut code = None;
    let mut port = dev_lan::DEFAULT_PORT;
    let mut view_only = false;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--port" => port = it.next().ok_or("--port needs a value")?.parse()?,
            "--view-only" => view_only = true,
            _ if host.is_none() => host = Some(a),
            _ if code.is_none() => code = Some(a),
            other => return Err(format!("unknown argument {other}").into()),
        }
    }
    let (Some(host), Some(code)) = (host, code) else {
        return Err(
            "usage: rapport-viewer <agent-host> <pairing-code> [--port N] [--view-only]".into(),
        );
    };
    init_process();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let (peer, events) = rt.block_on(Peer::new(TransportConfig::new(Role::Controller)))?;
    let peer = Arc::new(peer);
    let offer = rt.block_on(async {
        peer.create_offer().await?;
        peer.local_sdp_after_gathering(Duration::from_secs(10))
            .await
    })?;
    println!("pairing with {host}:{port} ...");
    let answer = dev_lan::controller_pair((host.as_str(), port), &code, &offer)?;
    rt.block_on(peer.accept_answer(&answer))?;
    let expected_fp = sdp_fingerprint(&answer)?;

    let (net_tx, net_rx) = mpsc::unbounded_channel();
    let (ui_tx, ui_rx) = std::sync::mpsc::channel();
    rt.spawn(net_loop(peer.clone(), events, net_rx, ui_tx, expected_fp));

    UI.with(|u| {
        *u.borrow_mut() = Some(Ui {
            net: net_tx,
            view_only,
            video: (1920, 1080),
            cursors: HashMap::new(),
            cursor: None,
            cursor_hidden: false,
            buttons_down: 0,
        })
    });
    let r = ui_loop(ui_rx, &host, view_only);
    with_ui(|u| {
        let _ = u.net.send(ToNet::Hangup);
    });
    std::thread::sleep(Duration::from_millis(300));
    let _ = rt.block_on(peer.close());
    r
}

async fn net_loop(
    peer: Arc<Peer>,
    mut events: mpsc::Receiver<Event>,
    mut from_ui: mpsc::UnboundedReceiver<ToNet>,
    to_ui: std::sync::mpsc::Sender<ToUi>,
    expected_fp: [u8; 32],
) {
    let mut session =
        ControllerSession::new(Instant::now(), vec![Permission::View, Permission::Input], 0);
    let mut active_display = 1u32;
    let mut sent_shapes: HashSet<u32> = HashSet::new();
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let mut last_rtt = Instant::now();
    let end = |why: String| {
        let _ = to_ui.send(ToUi::Ended(why));
    };
    loop {
        tokio::select! {
            ev = events.recv() => {
                let Some(ev) = ev else { return end("transport closed".into()) };
                match ev {
                    Event::Connected => {
                        if let Err(e) = peer.verify_remote_fingerprint(&expected_fp).await {
                            return end(format!("security: {e}"));
                        }
                    }
                    Event::ChannelOpen(Channel::Control) => {
                        let o = session.hello(Instant::now());
                        let _ = peer.send(o.channel, &o.data).await;
                    }
                    Event::Data { channel: Channel::Control, data } => {
                        let Ok(evs) = session.on_control(Instant::now(), &data) else { continue };
                        for e in evs {
                            match e {
                                ControllerEvent::Send(o) => {
                                    let _ = peer.send(o.channel, &o.data).await;
                                }
                                ControllerEvent::Ready { displays, active_display: a, granted } => {
                                    active_display = a;
                                    let (w, h) = displays.iter().find(|d| d.display_id == a).map_or((1920, 1080), |d| (d.width, d.height));
                                    let _ = to_ui.send(ToUi::Ready { width: w, height: h, permissions: granted });
                                }
                                ControllerEvent::Notice { kind } => {
                                    let name = NoticeKind::try_from(kind).map_or("unknown".into(), |k| k.as_str_name().to_owned());
                                    eprintln!("notice from agent: {name}");
                                }
                                ControllerEvent::Hangup { reason } => {
                                    let name = ErrorCode::try_from(reason).map_or("unknown".into(), |c| c.as_str_name().to_owned());
                                    return end(format!("agent hung up ({name})"));
                                }
                                ControllerEvent::SessionLost => return end("session lost".into()),
                                _ => {}
                            }
                        }
                    }
                    Event::Data { channel: Channel::Cursor, data } => {
                        if let Ok(Some(ControllerEvent::Cursor { visible, shape_id, .. })) = session.on_cursor(&data) {
                            if !sent_shapes.contains(&shape_id)
                                && let Some(s) = session.cursor_shape(shape_id)
                            {
                                sent_shapes.insert(shape_id);
                                let _ = to_ui.send(ToUi::CursorShape {
                                    id: shape_id,
                                    width: s.width,
                                    height: s.height,
                                    hotspot: (s.hotspot_x, s.hotspot_y),
                                    rgba: s.rgba.clone(),
                                });
                            }
                            let _ = to_ui.send(ToUi::Cursor { id: shape_id, visible });
                        }
                    }
                    Event::VideoFrame { data, .. } => {
                        let _ = to_ui.send(ToUi::Video(data));
                    }
                    Event::Disconnected | Event::Failed | Event::Closed => return end(format!("connection {ev:?}")),
                    _ => {}
                }
            }
            msg = from_ui.recv() => {
                let Some(msg) = msg else { return };
                let out = match msg {
                    ToNet::Key { hid, down } => session.key(hid, down, None),
                    ToNet::Move { x, y } => session.mouse_move(active_display, x, y),
                    ToNet::Button { button, down } => session.mouse_button(button, down),
                    ToNet::Wheel { dx, dy } => session.wheel(dx, dy),
                    ToNet::ReleaseAll => session.release_all(),
                    ToNet::RequestKeyframe => {
                        let _ = peer.request_keyframe().await;
                        continue;
                    }
                    ToNet::Hangup => session.hangup(ErrorCode::EndedByPeer as i32),
                };
                let _ = peer.send(out.channel, &out.data).await;
            }
            _ = tick.tick() => {
                for e in session.tick(Instant::now()) {
                    match e {
                        ControllerEvent::Send(o) => {
                            let _ = peer.send(o.channel, &o.data).await;
                        }
                        ControllerEvent::SessionLost => return end("session lost (no heartbeat)".into()),
                        _ => {}
                    }
                }
                if last_rtt.elapsed() >= Duration::from_secs(1) {
                    last_rtt = Instant::now();
                    let _ = to_ui.send(ToUi::Rtt(session.rtt()));
                }
            }
        }
    }
}

fn ui_loop(rx: std::sync::mpsc::Receiver<ToUi>, host: &str, view_only: bool) -> Res<()> {
    let hwnd = create_window()?;
    let device = create_device()?;
    let mut presenter = Presenter::new(&device, hwnd)?;
    let mut decoder: Option<MfDecoder> = None;
    let mut stream_hint = (1920u32, 1080u32);
    let mut frame_id = 0u64;
    let mut frames = 0u32;
    let mut rtt: Option<Duration> = None;
    let mut last_title = Instant::now();
    let mut last_kf_request = Instant::now() - Duration::from_secs(1);
    let mut waiting_key = true;
    let mode = if view_only { "view only" } else { "control" };
    loop {
        // SAFETY: standard message pump on the UI thread.
        unsafe {
            let mut msg = MSG::default();
            while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                if msg.message == WM_QUIT {
                    return Ok(());
                }
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        let Ok(m) = rx.recv_timeout(Duration::from_millis(2)) else {
            continue;
        };
        match m {
            ToUi::Video(data) => {
                let is_key = rapport_h264_has_idr(&data);
                if waiting_key && !is_key {
                    continue;
                }
                waiting_key = false;
                if decoder.is_none() {
                    decoder = Some(MfDecoder::new(&device, stream_hint.0, stream_hint.1)?);
                }
                let Some(dec) = decoder.as_mut() else {
                    continue;
                };
                match dec.decode(&data, frame_id) {
                    Ok(out) => {
                        let size = dec.video_size().unwrap_or(stream_hint);
                        with_ui(|u| u.video = size);
                        for f in out {
                            presenter.present(&f, size, false)?;
                            frames += 1;
                        }
                    }
                    Err(e) => {
                        eprintln!("decode: {e}");
                        waiting_key = true;
                        if last_kf_request.elapsed() > Duration::from_millis(500) {
                            last_kf_request = Instant::now();
                            with_ui(|u| {
                                let _ = u.net.send(ToNet::RequestKeyframe);
                            });
                        }
                    }
                }
                frame_id += 1;
            }
            ToUi::Ready {
                width,
                height,
                permissions,
            } => {
                stream_hint = (width, height);
                println!(
                    "session ready: remote display {width}x{height}, permissions {permissions:?}"
                );
            }
            ToUi::CursorShape {
                id,
                width,
                height,
                hotspot,
                rgba,
            } => {
                if let Some(c) = make_cursor(width, height, hotspot, &rgba) {
                    with_ui(|u| {
                        u.cursors.insert(id, c);
                    });
                }
            }
            ToUi::Cursor { id, visible } => {
                with_ui(|u| {
                    u.cursor_hidden = !visible;
                    if let Some(c) = u.cursors.get(&id) {
                        u.cursor = Some(*c);
                    }
                });
            }
            ToUi::Rtt(r) => rtt = r,
            ToUi::Ended(why) => {
                println!("session ended: {why}");
                // SAFETY: destroying our own window.
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
            }
        }
        if last_title.elapsed() >= Duration::from_secs(1) {
            let fps = f64::from(frames) / last_title.elapsed().as_secs_f64();
            let (w, h) = with_ui(|u| u.video).unwrap_or_default();
            let hw = decoder
                .as_ref()
                .map_or("-", |d| if d.is_hardware() { "hw" } else { "sw" });
            let rtt = rtt.map_or("-".into(), |r| format!("{} ms", r.as_millis()));
            let title = format!(
                "Rapport viewer — {host} — {mode} — {w}x{h} — {fps:.0} fps — rtt {rtt} — decode {hw}"
            );
            // SAFETY: setting our own window's title.
            unsafe {
                let _ = SetWindowTextW(hwnd, &HSTRING::from(title));
            }
            frames = 0;
            last_title = Instant::now();
        }
    }
}

/// True if the access unit contains an IDR slice (NAL type 5).
fn rapport_h264_has_idr(au: &[u8]) -> bool {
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

fn create_window() -> Res<HWND> {
    // SAFETY: plain Win32 window creation.
    unsafe {
        let inst = GetModuleHandleW(None)?;
        let class = w!("RapportViewer");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: inst.into(),
            lpszClassName: class,
            hCursor: LoadCursorW(None, IDC_ARROW)?,
            ..Default::default()
        };
        RegisterClassW(&wc);
        Ok(CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            class,
            w!("Rapport viewer"),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            1600,
            950,
            None,
            None,
            Some(inst.into()),
            None,
        )?)
    }
}

fn send(msg: ToNet) {
    with_ui(|u| {
        if !u.view_only || matches!(msg, ToNet::RequestKeyframe | ToNet::Hangup) {
            let _ = u.net.send(msg);
        }
    });
}

fn client_size(hwnd: HWND) -> (u32, u32) {
    let mut r = windows::Win32::Foundation::RECT::default();
    // SAFETY: out-pointer to a local.
    let _ = unsafe { GetClientRect(hwnd, &mut r) };
    (
        ((r.right - r.left).max(1)) as u32,
        ((r.bottom - r.top).max(1)) as u32,
    )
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
            let was_down = (l >> 30) & 1 == 1;
            if down && was_down {
                return LRESULT(0); // auto-repeat: the remote OS repeats itself
            }
            let scan = ((l >> 16) & 0xFF) as u8;
            let extended = (l >> 24) & 1 == 1;
            let vk = (wp.0 & 0xFFFF) as u16;
            let hid = if vk == VK_PAUSE.0 {
                Some(special::PAUSE)
            } else if vk == VK_NUMLOCK.0 {
                Some(0x53)
            } else {
                pc_to_hid(scan, extended)
            };
            if let Some(hid) = hid {
                send(ToNet::Key { hid, down });
            }
            // Swallow Alt/F10 so the local menu does not activate; the keys
            // go to the remote machine. Close the window with its X button.
            LRESULT(0)
        }
        WM_MOUSEMOVE => {
            let (x, y) = mouse_point(lp);
            let video = with_ui(|u| u.video).unwrap_or((1920, 1080));
            if x >= 0
                && y >= 0
                && let Some((nx, ny)) = rapport_decoder::window_to_normalized(
                    video,
                    client_size(hwnd),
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
                    let x = (wp.0 >> 16) & 0xFFFF;
                    let b = if x == 1 {
                        MouseButton::Back
                    } else {
                        MouseButton::Forward
                    };
                    (b, msg == WM_XBUTTONDOWN)
                }
            };
            // Keep receiving mouse events while a button is held (drags).
            with_ui(|u| {
                if down {
                    u.buttons_down += 1;
                    // SAFETY: capturing the mouse for our own window.
                    unsafe {
                        let _ = SetCapture(hwnd);
                    }
                } else {
                    u.buttons_down = u.buttons_down.saturating_sub(1);
                    if u.buttons_down == 0 {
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
        WM_KILLFOCUS => {
            // Keys held while switching away would otherwise stay down remotely.
            send(ToNet::ReleaseAll);
            with_ui(|u| u.buttons_down = 0);
            LRESULT(0)
        }
        WM_SETCURSOR if (lp.0 as u32 & 0xFFFF) == HTCLIENT => {
            let cur = with_ui(|u| (u.cursor_hidden, u.cursor)).unwrap_or((false, None));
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
        WM_DESTROY => {
            // SAFETY: standard shutdown.
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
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
