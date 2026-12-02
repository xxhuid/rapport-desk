//! encode-bench: capture + encode on this machine (tests T1-2 / T1-3).
//!
//! ```text
//! cargo run -p rapport-encoder --release --example encode-bench -- [seconds] [max-height] [kbps] [fps] [out.h264]
//! ```
//!
//! * `max-height`: 0 = native resolution, e.g. 1080 or 1440 to scale down.
//! * `out.h264`: optional raw Annex-B stream for playback (e.g. VLC/ffplay).
//!   It contains your screen: keep it outside the repository.
//!
//! The encoder only sees frames when the screen changes, like the product.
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
    eprintln!("encode-bench is Windows-only for now");
}

#[cfg(windows)]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    use rapport_capture::{CaptureError, Capturer, windows::DxgiCapturer, windows::init_process};
    use rapport_encoder::{Codec, EncoderConfig, nal_units};
    use std::io::Write;
    use std::time::{Duration, Instant};

    init_process();
    let args: Vec<String> = std::env::args().collect();
    let num = |i: usize, d: u32| args.get(i).and_then(|s| s.parse().ok()).unwrap_or(d);
    let secs = num(1, 20);
    let max_h = num(2, 0);
    let kbps = num(3, 8000);
    let fps = num(4, 60);
    let out_path = args.get(5).filter(|s| !s.is_empty() && *s != "-").cloned();

    let mut cap = DxgiCapturer::new(None)?;
    let d = cap.display().clone();
    let (w, h) = EncoderConfig::fit(d.width, d.height, if max_h == 0 { u32::MAX } else { max_h });
    let cfg = EncoderConfig {
        codec: Codec::H264,
        width: w,
        height: h,
        fps,
        bitrate_kbps: kbps,
        keyframe_interval_s: 60,
    };
    let pref = match std::env::var("RAPPORT_ENCODER").as_deref() {
        Ok("openh264") => rapport_encoder::windows::Preference::OpenH264Only,
        Ok("hardware") => rapport_encoder::windows::Preference::HardwareOnly,
        _ => rapport_encoder::windows::Preference::Auto,
    };
    let mut enc = rapport_encoder::windows::create(cap.device(), (d.width, d.height), cfg, pref)?;
    println!(
        "display: {}x{} scale {}%",
        d.width, d.height, d.scale_percent
    );
    println!(
        "encoder: {} ({:?}), output {w}x{h} @ {fps} fps, {kbps} kbps",
        enc.name(),
        enc.backend()
    );
    let mut out = match &out_path {
        Some(p) => Some(std::io::BufWriter::new(std::fs::File::create(p)?)),
        None => None,
    };
    println!(
        "\n  sec | frames in/out | encode ms p50/max | capture->encoded ms p50/max | Mbps | kB/frame avg/max | keyframes | state"
    );

    let start = Instant::now();
    let mut sec_start = Instant::now();
    let (mut fin, mut fout, mut keys) = (0u32, 0u32, 0u32);
    let mut enc_ms: Vec<f64> = Vec::new();
    let mut e2e_ms: Vec<f64> = Vec::new();
    let mut bytes: u64 = 0;
    let mut max_frame: usize = 0;
    let mut first = true;
    let mut state = String::from("ok");
    let mut sec = 0;
    let mut nal_summary: Option<String> = None;
    let min_interval = Duration::from_secs_f64(1.0 / f64::from(fps.max(1)));
    let mut last_encode = Instant::now() - min_interval;

    while start.elapsed() < Duration::from_secs(u64::from(secs)) {
        match cap.capture(Duration::from_millis(20)) {
            Ok(c) => {
                // Respect the target frame rate like the product will.
                if let Some(f) = c.frame.filter(|_| last_encode.elapsed() >= min_interval) {
                    last_encode = Instant::now();
                    fin += 1;
                    match enc.encode(&f, first) {
                        Ok(Some(e)) => {
                            first = false;
                            fout += 1;
                            enc_ms.push(e.encode_time.as_secs_f64() * 1000.0);
                            e2e_ms.push(e.captured_at.elapsed().as_secs_f64() * 1000.0);
                            bytes += e.data.len() as u64;
                            max_frame = max_frame.max(e.data.len());
                            if e.keyframe {
                                keys += 1;
                            }
                            if nal_summary.is_none() {
                                let types: Vec<String> = nal_units(&e.data)
                                    .iter()
                                    .map(|(t, l)| format!("{t}:{l}"))
                                    .collect();
                                nal_summary = Some(types.join(" "));
                            }
                            if let Some(o) = out.as_mut() {
                                o.write_all(&e.data)?;
                            }
                        }
                        Ok(None) => {}
                        Err(e) => state = format!("encode error: {e}"),
                    }
                }
            }
            Err(CaptureError::DesktopUnavailable) => {
                state = "desktop unavailable".into();
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) => {
                state = format!("capture error: {e}");
                std::thread::sleep(Duration::from_millis(200));
            }
        }
        if sec_start.elapsed() >= Duration::from_secs(1) {
            sec += 1;
            let p = |v: &mut Vec<f64>| -> (f64, f64) {
                v.sort_by(|a, b| a.total_cmp(b));
                (
                    v.get(v.len() / 2).copied().unwrap_or(f64::NAN),
                    v.last().copied().unwrap_or(f64::NAN),
                )
            };
            let (e50, emax) = p(&mut enc_ms);
            let (t50, tmax) = p(&mut e2e_ms);
            let mbps = bytes as f64 * 8.0 / 1e6 / sec_start.elapsed().as_secs_f64();
            let avg_kb = if fout > 0 {
                bytes as f64 / f64::from(fout) / 1024.0
            } else {
                f64::NAN
            };
            println!(
                "  {sec:>3} | {fin:>6}/{fout:<6} | {e50:>7.2} / {emax:>6.2} | {t50:>12.2} / {tmax:>8.2} | {mbps:>5.2} | {avg_kb:>7.1} / {:>6.1} | {keys:>9} | {state}",
                max_frame as f64 / 1024.0
            );
            sec_start = Instant::now();
            (fin, fout, keys, bytes, max_frame) = (0, 0, 0, 0, 0);
            enc_ms.clear();
            e2e_ms.clear();
            state = "ok".into();
        }
    }
    if let Some(n) = nal_summary {
        println!("\nfirst access unit NAL types (type:bytes): {n}");
    }
    if let Some(p) = out_path {
        println!("wrote {p}");
    }
    Ok(())
}
