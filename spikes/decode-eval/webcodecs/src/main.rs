//! Option B: encoded H.264 frames go from Rust to the WebView over a Tauri
//! channel (raw bytes); the page decodes them with WebCodecs and draws them
//! on a canvas, then reports the frame id back so Rust can compute the
//! capture -> shown latency.
//!
//! Usage: decode-eval-webcodecs [seconds=30] [max-height=1080]

use decode_eval_source::{SourceConfig, Stats, init_process, start};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::State;

struct App {
    stats: Arc<Stats>,
    started: AtomicBool,
    cfg: SourceConfig,
}

#[tauri::command]
fn start_stream(app: State<'_, App>, on_frame: Channel<InvokeResponseBody>) {
    if app.started.swap(true, Ordering::SeqCst) {
        return;
    }
    let stats = app.stats.clone();
    start(app.cfg, stats, move |p| {
        // Header: id (u32 LE), keyframe (u8), 3 bytes padding, then Annex-B.
        let mut buf = Vec::with_capacity(8 + p.data.len());
        buf.extend_from_slice(&p.id.to_le_bytes());
        buf.push(u8::from(p.keyframe));
        buf.extend_from_slice(&[0, 0, 0]);
        buf.extend_from_slice(&p.data);
        let _ = on_frame.send(InvokeResponseBody::Raw(buf));
    });
}

#[tauri::command]
fn shown(app: State<'_, App>, id: u32) {
    app.stats.shown(id);
}

#[tauri::command]
fn request_keyframe(app: State<'_, App>) {
    app.stats.force_keyframe.store(true, Ordering::Relaxed);
}

#[tauri::command]
fn log(msg: String) {
    eprintln!("page: {msg}");
}

fn main() {
    init_process();
    let args: Vec<String> = std::env::args().collect();
    let secs: u32 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(30);
    let max_height: u32 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1080);
    let stats = Arc::new(Stats::default());
    let cfg = SourceConfig { max_height, kbps: 8000, fps: 60 };

    let reporter = stats.clone();
    std::thread::spawn(move || {
        let cpu0 = cpu_time::ProcessTime::now();
        for sec in 1..=secs {
            std::thread::sleep(Duration::from_secs(1));
            println!("{}", reporter.report_line(sec));
        }
        println!("\nOPTION B (WebCodecs) max-height {max_height}: {}", reporter.summary());
        println!("process CPU: {:.1} s over {secs} s", cpu0.elapsed().as_secs_f64());
        std::process::exit(0);
    });

    tauri::Builder::default()
        .manage(App { stats, started: AtomicBool::new(false), cfg })
        .invoke_handler(tauri::generate_handler![start_stream, shown, request_keyframe, log])
        .run(tauri::generate_context!())
        .unwrap_or_else(|e| eprintln!("tauri error: {e}"));
}
