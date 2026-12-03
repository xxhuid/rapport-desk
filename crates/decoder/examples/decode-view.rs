//! decode-view: capture -> encode -> decode -> display on one machine.
//!
//! ```text
//! cargo run -p rapport-decoder --release --example decode-view -- [seconds=20] [max-height=1080]
//! ```
//!
//! Prints capture -> presented latency each second. Resize the window to
//! check letterboxing. Developer tool: output is English and not localized.

#[cfg(not(windows))]
fn main() {
    eprintln!("decode-view is Windows-only for now");
}

#[cfg(windows)]
fn main() {
    if let Err(e) = app::run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(windows)]
mod app {
    use rapport_capture::Capturer;
    use rapport_decoder::windows::{MfDecoder, Presenter, create_device};
    use rapport_encoder::{Codec, EncoderConfig};
    use std::collections::HashMap;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::*;
    use windows::core::w;

    type Res<T> = Result<T, Box<dyn std::error::Error>>;

    struct Frame {
        id: u64,
        data: Vec<u8>,
        keyframe: bool,
        size: (u32, u32),
        captured_at: Instant,
    }

    extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        // SAFETY: standard window procedure.
        unsafe {
            if msg == WM_DESTROY {
                PostQuitMessage(0);
                return LRESULT(0);
            }
            DefWindowProcW(hwnd, msg, wp, lp)
        }
    }

    fn window() -> Res<HWND> {
        // SAFETY: plain Win32 window creation.
        unsafe {
            let inst = GetModuleHandleW(None)?;
            let class = w!("RapportDecodeView");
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
                w!("decode-view (resize me)"),
                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                100,
                100,
                1280,
                800,
                None,
                None,
                Some(inst.into()),
                None,
            )?)
        }
    }

    fn source(max_h: u32, tx: mpsc::Sender<Frame>) {
        std::thread::spawn(move || {
            let r = (|| -> Res<()> {
                let mut cap = rapport_capture::windows::DxgiCapturer::new(None)?;
                let d = cap.display().clone();
                let (w, h) = EncoderConfig::fit(d.width, d.height, max_h);
                let cfg = EncoderConfig {
                    codec: Codec::H264,
                    width: w,
                    height: h,
                    fps: 60,
                    bitrate_kbps: 8000,
                    keyframe_interval_s: 60,
                };
                let mut enc = rapport_encoder::windows::create(
                    cap.device(),
                    (d.width, d.height),
                    cfg,
                    Default::default(),
                )?;
                let mut id = 0u64;
                let mut first = true;
                loop {
                    let Some(f) = cap.capture(Duration::from_millis(20))?.frame else {
                        continue;
                    };
                    if let Some(e) = enc.encode(&f, first)? {
                        first = false;
                        tx.send(Frame {
                            id,
                            data: e.data,
                            keyframe: e.keyframe,
                            size: (w, h),
                            captured_at: e.captured_at,
                        })?;
                        id += 1;
                    }
                }
            })();
            if let Err(e) = r {
                eprintln!("source stopped: {e}");
            }
        });
    }

    pub fn run() -> Res<()> {
        rapport_capture::windows::init_process();
        let args: Vec<String> = std::env::args().collect();
        let secs: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(20);
        let max_h: u32 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1080);
        let (tx, rx) = mpsc::channel();
        source(max_h, tx);
        let hwnd = window()?;
        let device = create_device()?;
        let mut presenter = Presenter::new(&device, hwnd)?;
        let mut decoder: Option<MfDecoder> = None;
        let mut captured: HashMap<u64, Instant> = HashMap::new();
        let (mut lat, mut all): (Vec<f64>, Vec<f64>) = (Vec::new(), Vec::new());
        let start = Instant::now();
        let mut tick = Instant::now();
        let mut waiting_key = true;
        while start.elapsed() < Duration::from_secs(secs) {
            // SAFETY: standard message pump.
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
            if let Ok(f) = rx.recv_timeout(Duration::from_millis(2)) {
                if waiting_key && !f.keyframe {
                    continue;
                }
                waiting_key = false;
                if decoder.is_none() {
                    let d = MfDecoder::new(&device, f.size.0, f.size.1)?;
                    println!("decoder: hardware (DXVA) = {}", d.is_hardware());
                    decoder = Some(d);
                }
                captured.insert(f.id, f.captured_at);
                let Some(dec) = decoder.as_mut() else {
                    continue;
                };
                for out in dec.decode(&f.data, f.id)? {
                    presenter.present(&out, f.size, false)?;
                    if let Some(t) = captured.remove(&out.id) {
                        let ms = t.elapsed().as_secs_f64() * 1000.0;
                        lat.push(ms);
                        all.push(ms);
                    }
                }
            }
            if tick.elapsed() >= Duration::from_secs(1) {
                tick = Instant::now();
                lat.sort_by(|a, b| a.total_cmp(b));
                let p50 = lat.get(lat.len() / 2).copied().unwrap_or(f64::NAN);
                let max = lat.last().copied().unwrap_or(f64::NAN);
                let (ww, wh) = presenter.window_size();
                println!(
                    "frames {:>3} | capture->presented p50 {p50:>5.1} max {max:>5.1} ms | window {ww}x{wh}",
                    lat.len()
                );
                lat.clear();
            }
        }
        all.sort_by(|a, b| a.total_cmp(b));
        let q = |x: f64| {
            all.get(((all.len().max(1) - 1) as f64 * x) as usize)
                .copied()
                .unwrap_or(f64::NAN)
        };
        println!(
            "\nsummary: {} frames, p50 {:.1} p95 {:.1} p99 {:.1} ms",
            all.len(),
            q(0.5),
            q(0.95),
            q(0.99)
        );
        Ok(())
    }
}
