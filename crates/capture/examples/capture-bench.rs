//! capture-bench: measures screen capture on this machine (test T1-1).
//!
//! ```text
//! cargo run -p rapport-capture --release --example capture-bench -- [seconds] [display-id] [png-path]
//! ```
//!
//! Prints the display list, then once per second: frames captured, skipped
//! OS frames, capture time, dirty area, cursor events. Saves the first frame
//! as a PNG. Developer tool: output is English and not localized.

#[cfg(windows)]
fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("capture-bench is Windows-only for now");
}

#[cfg(windows)]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    use rapport_capture::{CaptureError, Capturer, windows::DxgiCapturer, windows::init_process};
    use std::time::{Duration, Instant};

    init_process();
    let args: Vec<String> = std::env::args().collect();
    let secs: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(30);
    let display: Option<u32> = args.get(2).and_then(|s| s.parse().ok());
    let png_path = resolve_png_path(args.get(3).map(String::as_str));

    let mut cap = DxgiCapturer::new(display)?;
    println!("displays:");
    for d in cap.displays()? {
        println!(
            "  #{} {} {}x{} at ({},{}) scale {}%{}",
            d.id,
            d.name,
            d.width,
            d.height,
            d.x,
            d.y,
            d.scale_percent,
            if d.primary { " primary" } else { "" }
        );
    }
    let d = cap.display().clone();
    println!("capturing #{} {} for {secs} s\n", d.id, d.name);
    let describe = |list: &[rapport_capture::DisplayInfo]| -> Vec<String> {
        list.iter()
            .map(|d| {
                format!(
                    "#{} {} {}x{} at ({},{}) scale {}%",
                    d.id, d.name, d.width, d.height, d.x, d.y, d.scale_percent
                )
            })
            .collect()
    };
    let mut known_displays = describe(&cap.displays()?);
    println!(
        "  sec | frames | skipped | process ms p50/max | present->capture ms p50/max | dirty % | cursor moves/shapes | state"
    );

    let start = Instant::now();
    let mut sec_start = Instant::now();
    let (mut frames, mut skipped, mut moves, mut shapes) = (0u32, 0u32, 0u32, 0u32);
    let mut times: Vec<f64> = Vec::new();
    let mut ages: Vec<f64> = Vec::new();
    let mut dirty_px: u64 = 0;
    let mut total_px: u64 = 0;
    let mut saved = false;
    let mut last_size: Option<(u32, u32)> = None;
    let mut state;
    let mut sec = 0;

    while start.elapsed() < Duration::from_secs(secs) {
        let t = Instant::now();
        match cap.capture(Duration::from_millis(50)) {
            Ok(c) => {
                if c.cursor_position.is_some() {
                    moves += 1;
                }
                if c.cursor_shape.is_some() {
                    shapes += 1;
                }
                if let Some(f) = c.frame {
                    let _ = t;
                    times.push(f.acquired_at.elapsed().as_secs_f64() * 1000.0);
                    if let Some(a) = f.present_age {
                        ages.push(a.as_secs_f64() * 1000.0);
                    }
                    frames += 1;
                    if last_size.is_some_and(|s| s != (f.width, f.height)) {
                        let d = cap.display();
                        println!(
                            "  (resolution changed: frames now {}x{}; display info now {}x{} scale {}%)",
                            f.width, f.height, d.width, d.height, d.scale_percent
                        );
                    }
                    last_size = Some((f.width, f.height));
                    skipped += f.accumulated.saturating_sub(1);
                    let area = u64::from(f.width) * u64::from(f.height);
                    total_px += area;
                    dirty_px += if f.dirty.is_empty() {
                        area
                    } else {
                        f.dirty
                            .iter()
                            .map(|r| u64::from(r.width) * u64::from(r.height))
                            .sum::<u64>()
                            .min(area)
                    };
                    if !saved {
                        // A failed screenshot must not abort the measurement.
                        saved = true;
                        let t0 = Instant::now();
                        match f.read_bgra().map_err(|e| e.to_string()).and_then(|bgra| {
                            save_png(&png_path, f.width, f.height, &bgra).map_err(|e| e.to_string())
                        }) {
                            Ok(()) => println!(
                                "  (saved first frame {}x{} to {} in {:.0} ms)",
                                f.width,
                                f.height,
                                png_path.display(),
                                t0.elapsed().as_secs_f64() * 1000.0
                            ),
                            Err(e) => println!(
                                "  (warning: could not save screenshot to {}: {e}; continuing)",
                                png_path.display()
                            ),
                        }
                    }
                }
                state = "ok".into();
            }
            Err(CaptureError::DesktopUnavailable) => {
                state = "desktop unavailable (lock screen / UAC?)".into();
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) => {
                state = format!("error: {e}");
                std::thread::sleep(Duration::from_millis(200));
            }
        }

        if sec_start.elapsed() >= Duration::from_secs(1) {
            // Report display topology changes (e.g. a remote-desktop tool
            // adding a virtual display) as they happen.
            if let Ok(list) = cap.displays() {
                let now = describe(&list);
                if now != known_displays {
                    println!("  (displays changed: {})", now.join(" | "));
                    known_displays = now;
                }
            }
            sec += 1;
            times.sort_by(|a, b| a.total_cmp(b));
            let p50 = times.get(times.len() / 2).copied().unwrap_or(f64::NAN);
            let max = times.last().copied().unwrap_or(f64::NAN);
            ages.sort_by(|a, b| a.total_cmp(b));
            let a50 = ages.get(ages.len() / 2).copied().unwrap_or(f64::NAN);
            let amax = ages.last().copied().unwrap_or(f64::NAN);
            let dirty = if total_px > 0 {
                dirty_px as f64 * 100.0 / total_px as f64
            } else {
                f64::NAN
            };
            println!(
                "  {sec:>3} | {frames:>6} | {skipped:>7} | {p50:>8.2} / {max:>6.2} | {a50:>14.2} / {amax:>10.2} | {dirty:>7.1} | {moves:>6} / {shapes:<6} | {state}"
            );
            sec_start = Instant::now();
            (frames, skipped, moves, shapes) = (0, 0, 0, 0);
            times.clear();
            ages.clear();
            (dirty_px, total_px) = (0, 0);
        }
    }
    Ok(())
}

/// `None` → `capture-bench.png` in the current directory. A directory (or a
/// path ending in a separator) → `capture-bench.png` inside it. Missing
/// parent directories are created when saving.
#[cfg(windows)]
fn resolve_png_path(arg: Option<&str>) -> std::path::PathBuf {
    const NAME: &str = "capture-bench.png";
    let Some(arg) = arg.filter(|a| !a.is_empty()) else {
        return NAME.into();
    };
    let p = std::path::PathBuf::from(arg);
    if arg.ends_with(['\\', '/']) || p.is_dir() {
        p.join(NAME)
    } else {
        p
    }
}

#[cfg(windows)]
fn save_png(
    path: &std::path::Path,
    w: u32,
    h: u32,
    bgra: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut rgba = bgra.to_vec();
    for px in rgba.as_chunks_mut::<4>().0 {
        px.swap(0, 2);
        px[3] = 255;
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let file = std::io::BufWriter::new(std::fs::File::create(path)?);
    let mut enc = png::Encoder::new(file, w, h);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    enc.write_header()?.write_image_data(&rgba)?;
    Ok(())
}
