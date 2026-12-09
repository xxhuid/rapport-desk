//! Windows [`FrameSource`]: DXGI desktop duplication + hardware/OpenH264
//! encoding (moved from the stage 1 LAN mode).

use std::time::{Duration, Instant};

use rapport_capture::{CaptureError, Capturer as _};
use rapport_encoder::{Codec, EncoderConfig};

use super::{Control, CursorPos, CursorShape, DesktopState, FrameSource, SourceOutput, VideoFrame};

type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// After the picture stops changing, re-encode the last frame a few times:
/// each pass refines the static image, so it ends up sharp even though the
/// last change was encoded under a tight bitrate.
const IDLE_REFRESH_AFTER: Duration = Duration::from_millis(300);
const IDLE_REFRESH_INTERVAL: Duration = Duration::from_millis(100);
const IDLE_REFRESH_FRAMES: u32 = 10;
/// Keyframe interval when nothing asks for one earlier.
const KEYFRAME_INTERVAL_S: u32 = 60;

pub struct DxgiSource {
    fps: u32,
}

impl DxgiSource {
    pub fn new(fps: u32) -> Self {
        Self { fps: fps.max(1) }
    }
}

impl FrameSource for DxgiSource {
    fn run(&mut self, ctl: &Control, out: &mut dyn FnMut(SourceOutput)) -> Res<()> {
        let frame_dur = Duration::from_secs_f64(1.0 / f64::from(self.fps));
        // Windows shows the secure desktop (UAC, lock screen), which a
        // process in the user session cannot capture (stage 3 service).
        let mut secure_desktop = false;
        'display: while !ctl.stopped() {
            let display_id = ctl.display_id();
            let max_height = ctl.max_height();
            let setup = Instant::now();
            let mut cap = rapport_capture::windows::DxgiCapturer::new(Some(display_id))
                .map_err(|e| e.to_string())?;
            let capture_ms = setup.elapsed().as_millis();
            let d = cap.display().clone();
            let (w, h) = EncoderConfig::fit(d.width, d.height, max_height);
            let mut kbps = ctl.target_kbps();
            let cfg = EncoderConfig {
                codec: Codec::H264,
                width: w,
                height: h,
                fps: self.fps,
                bitrate_kbps: kbps,
                keyframe_interval_s: KEYFRAME_INTERVAL_S,
            };
            let mut enc = rapport_encoder::windows::create(
                cap.device(),
                (d.width, d.height),
                cfg,
                Default::default(),
            )
            .map_err(|e| e.to_string())?;
            tracing::info!(
                "capture #{} {}x{} -> {w}x{h} via {} ({kbps} kbps), set up in {} ms (capture {capture_ms} ms)",
                d.id,
                d.width,
                d.height,
                enc.name(),
                setup.elapsed().as_millis()
            );
            ctl.request_keyframe();
            let mut last = Instant::now() - frame_dur;
            // The most recent screen image, kept so a keyframe request or an
            // idle refresh can be answered while the screen does not change
            // (DXGI produces no frames then).
            let mut last_frame: Option<rapport_capture::Frame> = None;
            let mut last_change = Instant::now();
            let mut refresh_left = 0u32;
            // A new image arrived but has not been encoded yet (frame pacing).
            let mut pending = false;
            while !ctl.stopped() {
                if ctl.display_id() != display_id || ctl.max_height() != max_height {
                    continue 'display; // new display or resolution: rebuild
                }
                let c = match cap.capture(Duration::from_millis(10)) {
                    Ok(c) => {
                        if secure_desktop {
                            secure_desktop = false;
                            tracing::info!("back on the normal desktop");
                            out(SourceOutput::Desktop(DesktopState::Available));
                            ctl.request_keyframe();
                        }
                        c
                    }
                    Err(CaptureError::DesktopUnavailable) => {
                        if !secure_desktop {
                            secure_desktop = true;
                            tracing::info!(
                                "secure desktop shown (UAC or lock screen): not capturable"
                            );
                            out(SourceOutput::Desktop(DesktopState::Secure));
                        }
                        std::thread::sleep(Duration::from_millis(200));
                        continue;
                    }
                    Err(e) => return Err(e.to_string().into()),
                };
                if let Some(s) = c.cursor_shape {
                    out(SourceOutput::CursorShape(CursorShape {
                        width: s.width,
                        height: s.height,
                        hotspot: (s.hotspot_x, s.hotspot_y),
                        rgba: s.rgba.into(),
                    }));
                }
                if let Some(p) = c.cursor_position {
                    out(SourceOutput::CursorPos(CursorPos {
                        display_id,
                        x: rapport_input::normalize(p.x.max(0) as u32, d.width),
                        y: rapport_input::normalize(p.y.max(0) as u32, d.height),
                        visible: p.visible,
                    }));
                }
                if let Some(f) = c.frame {
                    if (f.width, f.height) != (d.width, d.height) {
                        continue 'display; // resolution changed: rebuild encoder
                    }
                    last_frame = Some(f);
                    last_change = Instant::now();
                    refresh_left = IDLE_REFRESH_FRAMES;
                    pending = true;
                } else if !pending {
                    // Nothing new on screen: encode the last image again only
                    // for a keyframe request or a due idle refresh.
                    let keyframe_due = ctl.keyframe_pending();
                    let refresh_due = refresh_left > 0
                        && last_change.elapsed() >= IDLE_REFRESH_AFTER
                        && last.elapsed() >= IDLE_REFRESH_INTERVAL;
                    if !(keyframe_due || refresh_due) {
                        continue;
                    }
                    if !keyframe_due {
                        refresh_left -= 1;
                    }
                }
                let Some(f) = last_frame.as_ref() else {
                    continue;
                };
                if last.elapsed() < frame_dur {
                    continue;
                }
                last = Instant::now();
                pending = false;
                let target = ctl.target_kbps();
                if target.abs_diff(kbps) * 10 > kbps {
                    kbps = target;
                    let _ = enc.set_bitrate(kbps);
                }
                let key = ctl.take_keyframe();
                if key {
                    // Refine the keyframe afterwards as well.
                    refresh_left = IDLE_REFRESH_FRAMES;
                }
                match enc.encode(f, key) {
                    Ok(Some(e)) => out(SourceOutput::Video(VideoFrame {
                        data: e.data.into(),
                        duration: frame_dur,
                        keyframe: e.keyframe,
                    })),
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!("encode: {e}");
                        continue 'display;
                    }
                }
            }
        }
        Ok(())
    }
}

/// The process's private memory in MB (what Task Manager shows as
/// "Memory"), logged per session to spot leaks across reconnects.
#[cfg_attr(not(feature = "dev-lan"), allow(dead_code))]
pub fn private_memory_mb() -> Option<u64> {
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    // SAFETY: plain struct of integers; zero is a valid value.
    let mut c: PROCESS_MEMORY_COUNTERS_EX = unsafe { std::mem::zeroed() };
    let cb = u32::try_from(std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>()).ok()?;
    c.cb = cb;
    // SAFETY: the pseudo handle of this process and a correctly sized
    // out-struct (the EX layout extends the plain one).
    let ok = unsafe {
        K32GetProcessMemoryInfo(
            GetCurrentProcess(),
            (&raw mut c).cast::<PROCESS_MEMORY_COUNTERS>(),
            cb,
        )
    };
    (ok != 0).then_some(c.PrivateUsage as u64 / 1_000_000)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use rapport_protocol::v1::QualityMode;

    use super::DxgiSource;
    use crate::media::quality::NATIVE;
    use crate::media::{MediaPipeline, StreamLimits};

    /// Real capture and encoding, several sessions in a row, each on a new
    /// pipeline thread (the LAN mode's pattern). Needs a desktop session:
    /// `cargo test -p rapport-agent --features dev-lan -- --ignored`.
    #[test]
    #[ignore = "needs a real desktop and GPU"]
    fn sessions_in_a_row_get_video() {
        // Shows which encoder was picked (`--nocapture`).
        let _ = tracing_subscriber::fmt().with_test_writer().try_init();
        let p = MediaPipeline::new(|| Box::new(DxgiSource::new(30)));
        let limits = StreamLimits {
            max_kbps: 5_000,
            start_kbps: 3_000,
            max_height: NATIVE,
            quality: QualityMode::QualityAuto,
        };
        for round in 0..8 {
            let mut s = p.subscribe(1, limits, Instant::now());
            let deadline = Instant::now() + Duration::from_secs(10);
            let first = loop {
                match s.video.try_recv() {
                    Ok(f) => break f,
                    Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                        panic!("round {round}: capture stopped (see the log)")
                    }
                    Err(_) => {
                        assert!(Instant::now() < deadline, "round {round}: no frame");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
            };
            assert!(
                first.keyframe,
                "round {round}: first frame is not a keyframe"
            );
            drop(s);
            std::thread::sleep(Duration::from_millis(200));
            println!("round {round}: {:?} MB", super::private_memory_mb());
        }
    }
}
