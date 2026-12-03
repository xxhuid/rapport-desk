//! input-check: verifies keyboard and mouse injection on this machine (T1-5 / T1-6).
//!
//! ```text
//! cargo run -p rapport-input --release --example input-check -- cursor
//! cargo run -p rapport-input --release --example input-check -- type
//! ```
//!
//! * `cursor`: moves the pointer to 9 points on every display and compares
//!   with the real cursor position; restores the pointer afterwards.
//! * `type`: after a 5 s countdown, types into the focused window (open
//!   Notepad first): layout-dependent keys, Unicode text, then checks that
//!   ReleaseAll leaves no key held. Do NOT focus anything important.
//!
//! Developer tool: output is English and not localized.

#[cfg(windows)]
fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("input-check is Windows-only for now");
}

#[cfg(windows)]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    rapport_capture::windows::init_process();
    match std::env::args().nth(1).as_deref() {
        Some("cursor") => cursor(),
        Some("type") => typing(),
        Some("unicode") => unicode_experiment(),
        Some("app") => app_line(),
        Some("emoji") => emoji_methods(),
        Some("clipformats") => clip_formats(),
        Some("clipcheck") => clip_check(),
        _ => {
            eprintln!(
                "usage: input-check cursor | type | unicode | app | emoji | clipformats | clipcheck"
            );
            Ok(())
        }
    }
}

#[cfg(windows)]
fn displays() -> Result<Vec<rapport_input::DisplayRect>, Box<dyn std::error::Error>> {
    use rapport_capture::Capturer;
    let cap = rapport_capture::windows::DxgiCapturer::new(None)?;
    Ok(cap
        .displays()?
        .into_iter()
        .map(|d| rapport_input::DisplayRect {
            id: d.id,
            x: d.x,
            y: d.y,
            width: d.width,
            height: d.height,
        })
        .collect())
}

#[cfg(windows)]
fn cursor_pos() -> (i32, i32) {
    let mut p = windows::Win32::Foundation::POINT::default();
    // SAFETY: out-pointer to a local.
    let _ = unsafe { windows::Win32::UI::WindowsAndMessaging::GetCursorPos(&mut p) };
    (p.x, p.y)
}

#[cfg(windows)]
fn cursor() -> Result<(), Box<dyn std::error::Error>> {
    use rapport_input::{COORD_MAX, MouseEvent, to_desktop_pixel};
    let list = displays()?;
    let mut inj = rapport_input::create()?;
    inj.set_displays(&list);
    let original = cursor_pos();
    let h = COORD_MAX / 2;
    let points = [
        (0, 0),
        (h, 0),
        (COORD_MAX, 0),
        (0, h),
        (h, h),
        (COORD_MAX, h),
        (0, COORD_MAX),
        (h, COORD_MAX),
        (COORD_MAX, COORD_MAX),
    ];
    let mut worst = 0;
    for d in &list {
        println!(
            "display #{} {}x{} at ({},{})",
            d.id, d.width, d.height, d.x, d.y
        );
        for (x, y) in points {
            let want = to_desktop_pixel(&list, d.id, x, y)?;
            inj.mouse(MouseEvent::MoveAbsolute {
                display_id: d.id,
                x,
                y,
            })?;
            std::thread::sleep(std::time::Duration::from_millis(30));
            let got = cursor_pos();
            let err = (got.0 - want.0).abs().max((got.1 - want.1).abs());
            worst = worst.max(err);
            println!(
                "  target {:>5},{:<5} -> cursor {:>5},{:<5}  error {err} px",
                want.0, want.1, got.0, got.1
            );
        }
    }
    // Put the pointer back where the user left it.
    // SAFETY: plain setter.
    let _ =
        unsafe { windows::Win32::UI::WindowsAndMessaging::SetCursorPos(original.0, original.1) };
    println!(
        "\nworst error: {worst} px ({})",
        if worst <= 1 { "PASS" } else { "FAIL" }
    );
    Ok(())
}

#[cfg(windows)]
fn typing() -> Result<(), Box<dyn std::error::Error>> {
    use rapport_input::{InputInjector, LockState};
    use std::time::Duration;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, GetKeyState, VK_CAPITAL, VK_CONTROL, VK_SHIFT,
    };

    println!("Click into an empty Notepad window now. Typing starts in 5 s...");
    for i in (1..=5).rev() {
        println!("  {i}");
        std::thread::sleep(Duration::from_secs(1));
    }
    // Safety: this test presses Enter. Typing into a terminal would run the
    // typed lines as commands, so refuse unless Notepad has the focus.
    if !notepad_has_focus() {
        println!(
            "\nThe focused window is not Notepad: nothing was typed. Open Notepad, run again,"
        );
        println!("and click into Notepad during the countdown.");
        return Ok(());
    }
    let mut inj = rapport_input::create()?;
    let tap =
        |inj: &mut Box<dyn InputInjector>, hid: u32| -> Result<(), rapport_input::InputError> {
            inj.key(hid, true)?;
            inj.key(hid, false)
        };
    let pause = || std::thread::sleep(Duration::from_millis(15));

    // 1. Physical keys: "hello 123" then Shift+a (expects "A"), Enter.
    for hid in [0x0B, 0x08, 0x0F, 0x0F, 0x12, 0x2C, 0x1E, 0x1F, 0x20] {
        tap(&mut inj, hid)?;
        pause();
    }
    inj.key(0xE1, true)?; // Left Shift down
    tap(&mut inj, 0x04)?;
    inj.key(0xE1, false)?;
    tap(&mut inj, 0x28)?; // Enter

    // 2. Unicode text mode (works whatever the layout or IME).
    inj.text("Unicode: 你好，灵犀！ äöü ñ 日本語 🙂")?;
    tap(&mut inj, 0x28)?;

    // 3. An extended key (scancode with E0 prefix): Home on the empty line.
    tap(&mut inj, 0x4A)?;

    // 4. Stuck-key protection: hold Ctrl and Shift, then release_all.
    inj.key(0xE0, true)?;
    inj.key(0xE1, true)?;
    pause();
    inj.release_all()?;
    pause();
    // SAFETY: plain getters; high bit set = currently down.
    let held = unsafe {
        (GetAsyncKeyState(i32::from(VK_CONTROL.0)) as u16 & 0x8000 != 0)
            || (GetAsyncKeyState(i32::from(VK_SHIFT.0)) as u16 & 0x8000 != 0)
    };

    // 5. Caps Lock sync: turn it on, check, turn it back to how it was.
    // SAFETY: plain getter; low bit = toggled.
    let caps_before = unsafe { GetKeyState(i32::from(VK_CAPITAL.0)) } & 1 != 0;
    inj.sync_locks(LockState {
        caps: !caps_before,
        num: num_now(),
        scroll: false,
    })?;
    pause();
    // SAFETY: as above.
    let caps_flipped = (unsafe { GetKeyState(i32::from(VK_CAPITAL.0)) } & 1 != 0) != caps_before;
    inj.sync_locks(LockState {
        caps: caps_before,
        num: num_now(),
        scroll: false,
    })?;

    println!("\nExpected in Notepad:\n  hello 123A\n  Unicode: 你好，灵犀！ äöü ñ 日本語 🙂");
    println!(
        "Ctrl/Shift still held after release_all: {} ({})",
        held,
        if held { "FAIL" } else { "PASS" }
    );
    println!(
        "Caps Lock sync toggled the state: {} ({})",
        caps_flipped,
        if caps_flipped { "PASS" } else { "FAIL" }
    );
    Ok(())
}

#[cfg(windows)]
fn num_now() -> bool {
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetKeyState, VK_NUMLOCK};
    // SAFETY: plain getter.
    unsafe { GetKeyState(i32::from(VK_NUMLOCK.0)) & 1 != 0 }
}

/// True if the foreground window is Notepad (classic or Windows 11; both
/// use the window class "Notepad").
#[cfg(windows)]
fn notepad_has_focus() -> bool {
    use windows::Win32::UI::WindowsAndMessaging::{GetClassNameW, GetForegroundWindow};
    // SAFETY: plain getter; may return a null handle.
    let hwnd = unsafe { GetForegroundWindow() };
    if hwnd.is_invalid() {
        return false;
    }
    let mut buf = [0u16; 64];
    // SAFETY: buffer of 64 UTF-16 units; returns the length written.
    let n = unsafe { GetClassNameW(hwnd, &mut buf) };
    let n = usize::try_from(n).unwrap_or(0).min(buf.len());
    String::from_utf16_lossy(&buf[..n]) == "Notepad"
}

/// Characters for the Unicode experiment: (label, text).
#[cfg(windows)]
const UNICODE_SAMPLES: [(&str, &str); 15] = [
    ("01 ASCII", "a"),
    ("02 U+00E4", "ä"),
    ("03 U+00F1", "ñ"),
    ("04 U+00E9", "é"),
    ("05 U+00DF", "ß"),
    ("06 U+0142", "ł"),
    ("07 U+03B1", "α"),
    ("08 U+0416", "Ж"),
    ("09 U+4F60", "你"),
    ("10 U+65E5", "日"),
    ("11 U+FF0C", "，"),
    ("12 U+3042", "あ"),
    ("13 U+D55C", "한"),
    ("14 U+20AC", "€"),
    ("15 U+1F642", "🙂"),
];

/// T1-5 follow-up: types the same characters with three methods so the
/// owner can see which characters break and which method survives the IME.
#[cfg(windows)]
fn unicode_experiment() -> Result<(), Box<dyn std::error::Error>> {
    use std::time::Duration;
    println!("Click into an empty Notepad window now. Typing starts in 5 s...");
    println!("(The 'paste' method uses the clipboard; its text content is restored afterwards.)");
    for i in (1..=5).rev() {
        println!("  {i}");
        std::thread::sleep(Duration::from_secs(1));
    }
    if !notepad_has_focus() {
        println!("\nThe focused window is not Notepad: nothing was typed.");
        return Ok(());
    }
    let mut inj = rapport_input::create()?;
    let enter =
        |inj: &mut Box<dyn rapport_input::InputInjector>| -> Result<(), rapport_input::InputError> {
            inj.key(0x28, true)?;
            inj.key(0x28, false)
        };
    let saved = clipboard_text();

    // "text" is the library's text mode (WM_CHAR since the T1-5 follow-up);
    // "paste" is the clipboard alternative kept for comparison.
    for method in ["text", "paste"] {
        // Headers are plain ASCII, which arrived intact in T1-5 under the IME.
        inj.text(&format!("== {method} =="))?;
        enter(&mut inj)?;
        std::thread::sleep(Duration::from_millis(50));
        for (label, ch) in UNICODE_SAMPLES {
            let line = format!("{label} {ch}");
            match method {
                "text" => inj.text(&line)?,
                _ => paste(&mut inj, &line)?,
            }
            std::thread::sleep(Duration::from_millis(30));
            enter(&mut inj)?;
            std::thread::sleep(Duration::from_millis(30));
        }
    }
    if let Some(t) = saved {
        let _ = set_clipboard_text(&t);
    }
    println!("\nDone. Expected for each method: 15 lines '01 ASCII a' ... '15 U+1F642 🙂'.");
    println!("Please copy the whole Notepad content back.");
    Ok(())
}

/// Alternative: clipboard + Ctrl+V.
#[cfg(windows)]
fn paste(
    inj: &mut Box<dyn rapport_input::InputInjector>,
    text: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    set_clipboard_text(text)?;
    inj.key(0xE0, true)?; // Left Ctrl
    inj.key(0x19, true)?; // V
    inj.key(0x19, false)?;
    inj.key(0xE0, false)?;
    std::thread::sleep(std::time::Duration::from_millis(50));
    Ok(())
}

#[cfg(windows)]
fn set_clipboard_text(text: &str) -> Result<(), Box<dyn std::error::Error>> {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
    use windows::Win32::System::Ole::CF_UNICODETEXT;
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: standard clipboard sequence; the allocation is handed to the
    // clipboard on success (and owned by the system from then on).
    unsafe {
        OpenClipboard(None)?;
        let r = (|| -> windows::core::Result<()> {
            EmptyClipboard()?;
            let mem = GlobalAlloc(GMEM_MOVEABLE, wide.len() * 2)?;
            let p = GlobalLock(mem) as *mut u16;
            std::ptr::copy_nonoverlapping(wide.as_ptr(), p, wide.len());
            let _ = GlobalUnlock(mem);
            SetClipboardData(u32::from(CF_UNICODETEXT.0), Some(HANDLE(mem.0)))?;
            Ok(())
        })();
        let _ = CloseClipboard();
        r?;
    }
    Ok(())
}

#[cfg(windows)]
fn clipboard_text() -> Option<String> {
    use windows::Win32::Foundation::HGLOBAL;
    use windows::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard};
    use windows::Win32::System::Memory::{GlobalLock, GlobalUnlock};
    use windows::Win32::System::Ole::CF_UNICODETEXT;
    // SAFETY: read-only clipboard access, NUL-terminated UTF-16 text.
    unsafe {
        OpenClipboard(None).ok()?;
        let out = (|| {
            let h = GetClipboardData(u32::from(CF_UNICODETEXT.0)).ok()?;
            let g = HGLOBAL(h.0);
            let p = GlobalLock(g) as *const u16;
            if p.is_null() {
                return None;
            }
            let mut n = 0;
            while *p.add(n) != 0 {
                n += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, n));
            let _ = GlobalUnlock(g);
            Some(s)
        })();
        let _ = CloseClipboard();
        out
    }
}

/// Types one line into whatever window has focus, WITHOUT pressing Enter,
/// so it is safe to try in terminals, browsers and chat apps.
#[cfg(windows)]
fn app_line() -> Result<(), Box<dyn std::error::Error>> {
    use std::time::Duration;
    println!("Click into a text field of the app to test. Typing (no Enter) starts in 5 s...");
    for i in (1..=5).rev() {
        println!("  {i}");
        std::thread::sleep(Duration::from_secs(1));
    }
    let via_paste = rapport_input::windows::emoji_paste_possible();
    let mut inj = rapport_input::create()?;
    inj.text("Rapport 你好，灵犀！ äöü ñ 日本語 한국어 🙂")?;
    println!(
        "
emoji route: {}",
        if via_paste {
            "clipboard paste (clipboard was restorable)"
        } else {
            "WM_CHAR fallback (clipboard not restorable)"
        }
    );
    println!(
        "
Expected: Rapport 你好，灵犀！ äöü ñ 日本語 한국어 🙂"
    );
    Ok(())
}

/// Tries three window messages for a character outside the BMP (emoji),
/// labelled, WITHOUT pressing Enter. T1-5: WeChat dropped the emoji sent as
/// a WM_CHAR surrogate pair.
#[cfg(windows)]
fn emoji_methods() -> Result<(), Box<dyn std::error::Error>> {
    use std::time::Duration;
    use windows::Win32::Foundation::{LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_CHAR, WM_IME_CHAR, WM_UNICHAR};
    println!("Click into a text field of the app to test. Typing (no Enter) starts in 5 s...");
    for i in (1..=5).rev() {
        println!("  {i}");
        std::thread::sleep(Duration::from_secs(1));
    }
    let mut inj = rapport_input::create()?;
    let emoji = '\u{1F642}';
    let mut buf = [0u16; 2];
    let units: Vec<u16> = emoji.encode_utf16(&mut buf).to_vec();
    let hwnd = focused_window_for_test();
    let post = |msg: u32, w: usize| {
        // SAFETY: posting a message to the focused window.
        let _ = unsafe { PostMessageW(Some(hwnd), msg, WPARAM(w), LPARAM(1)) };
    };
    inj.text(" A:")?;
    for u in &units {
        post(WM_CHAR, usize::from(*u));
    }
    std::thread::sleep(Duration::from_millis(50));
    inj.text(" B:")?;
    post(WM_UNICHAR, emoji as usize);
    std::thread::sleep(Duration::from_millis(50));
    inj.text(" C:")?;
    for u in &units {
        post(WM_IME_CHAR, usize::from(*u));
    }
    std::thread::sleep(Duration::from_millis(50));
    inj.text(" end")?;
    println!(
        "\nExpected:  A:🙂 B:🙂 C:🙂 end   (A = WM_CHAR pair, B = WM_UNICHAR, C = WM_IME_CHAR pair)"
    );
    println!("Report which of A, B, C show the emoji.");
    Ok(())
}

#[cfg(windows)]
fn focused_window_for_test() -> windows::Win32::Foundation::HWND {
    use windows::Win32::UI::WindowsAndMessaging::{
        GUITHREADINFO, GetForegroundWindow, GetGUIThreadInfo, GetWindowThreadProcessId,
    };
    // SAFETY: plain getters; GUITHREADINFO.cbSize set as required.
    unsafe {
        let fg = GetForegroundWindow();
        let tid = GetWindowThreadProcessId(fg, None);
        let mut gi = GUITHREADINFO {
            cbSize: std::mem::size_of::<GUITHREADINFO>() as u32,
            ..Default::default()
        };
        if GetGUIThreadInfo(tid, &mut gi).is_ok() && !gi.hwndFocus.is_invalid() {
            gi.hwndFocus
        } else {
            fg
        }
    }
}

/// Read-only: lists the formats currently on the clipboard (names only,
/// never the content).
#[cfg(windows)]
fn clip_formats() -> Result<(), Box<dyn std::error::Error>> {
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EnumClipboardFormats, GetClipboardFormatNameW, OpenClipboard,
    };
    // SAFETY: read-only enumeration; closed below.
    unsafe {
        OpenClipboard(None)?;
        let mut f = 0u32;
        loop {
            f = EnumClipboardFormats(f);
            if f == 0 {
                break;
            }
            let mut buf = [0u16; 128];
            let n = GetClipboardFormatNameW(f, &mut buf);
            let name = if n > 0 {
                String::from_utf16_lossy(&buf[..n as usize])
            } else {
                match f {
                    1 => "CF_TEXT".into(),
                    2 => "CF_BITMAP".into(),
                    7 => "CF_OEMTEXT".into(),
                    8 => "CF_DIB".into(),
                    13 => "CF_UNICODETEXT".into(),
                    15 => "CF_HDROP (files)".into(),
                    16 => "CF_LOCALE".into(),
                    17 => "CF_DIBV5".into(),
                    _ => "(standard)".into(),
                }
            };
            println!("{f:>6}  {name}");
        }
        let _ = CloseClipboard();
    }
    Ok(())
}

/// Read-only: shows how the emoji fallback classifies the current clipboard
/// (format names, sizes and zero/non-zero byte counts; never the content).
#[cfg(windows)]
fn clip_check() -> Result<(), Box<dyn std::error::Error>> {
    use windows::Win32::Foundation::HGLOBAL;
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EnumClipboardFormats, GetClipboardData, GetClipboardFormatNameW,
        OpenClipboard,
    };
    use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    // SAFETY: read-only enumeration and reads within GlobalSize; closed below.
    unsafe {
        OpenClipboard(None)?;
        let mut f = 0u32;
        loop {
            f = EnumClipboardFormats(f);
            if f == 0 {
                break;
            }
            let mut buf = [0u16; 128];
            let n = GetClipboardFormatNameW(f, &mut buf);
            let name = if n > 0 {
                String::from_utf16_lossy(&buf[..n as usize])
            } else {
                format!("standard #{f}")
            };
            let (size, nonzero) = match GetClipboardData(f) {
                Ok(h) => {
                    let g = HGLOBAL(h.0);
                    let size = GlobalSize(g);
                    let p = GlobalLock(g) as *const u8;
                    let nz = if p.is_null() || size == 0 {
                        0
                    } else {
                        std::slice::from_raw_parts(p, size)
                            .iter()
                            .filter(|b| **b != 0)
                            .count()
                    };
                    if !p.is_null() {
                        let _ = GlobalUnlock(g);
                    }
                    (size, nz)
                }
                Err(_) => (0, 0),
            };
            println!("{f:>6}  {name:<45} size {size:>6}  non-zero bytes {nonzero}");
        }
        let _ = CloseClipboard();
    }
    println!(
        "verdict: {}",
        if rapport_input::windows::emoji_paste_possible() {
            "restorable -> emoji would be pasted"
        } else {
            "NOT restorable -> emoji falls back to WM_CHAR"
        }
    );
    Ok(())
}
