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
        _ => {
            eprintln!("usage: input-check cursor | type");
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
