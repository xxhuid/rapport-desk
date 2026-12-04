//! LAN development mode (stage 1): serves one session at a time and keeps
//! listening afterwards, with a new one-time pairing code for each attempt
//! (`--once`: exit after the first session).
//!
//! Threads:
//! * async runtime: transport events, session state machine, sending;
//! * capture thread: DXGI capture + encode (COM objects stay on it);
//! * input thread: owns the SendInput injector (text input sleeps).

use rapport_capture::{CaptureError, Capturer};
use rapport_encoder::{Codec, EncoderConfig};
use rapport_input::DisplayRect;
use rapport_protocol::Channel;
use rapport_protocol::v1::{DisplayInfo, ErrorCode, Permission, QualityMode};
use rapport_session::agent::InputCommand;
use rapport_session::dev_lan;
use rapport_session::{AgentAction, AgentSession};
use rapport_transport::{Event, Peer, Role, TransportConfig, sdp_fingerprint};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

use crate::quality::{NATIVE, ResolutionPolicy};

type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The encoder targets this fraction of the bandwidth estimate (ADR 0001).
const ENCODER_HEADROOM: f64 = 0.85;
const MIN_KBPS: u32 = 300;
/// After the picture stops changing, re-encode the last frame a few times:
/// each pass refines the static image, so it ends up sharp even though the
/// last change was encoded under a tight bitrate.
const IDLE_REFRESH_AFTER: Duration = Duration::from_millis(300);
const IDLE_REFRESH_INTERVAL: Duration = Duration::from_millis(100);
const IDLE_REFRESH_FRAMES: u32 = 10;

struct Options {
    port: u16,
    /// Operator limit on the encoded height; the quality policy decides
    /// below it.
    max_height: u32,
    max_kbps: u32,
    /// Bandwidth estimate to start from. The LAN mode starts high instead of
    /// ramping up from 1 Mbit/s (GCC grows ~8 % per second).
    start_kbps: u32,
    quality: QualityMode,
    fps: u32,
    /// Grant view only: input from the controller is refused (for testing a
    /// controller on the same computer without a feedback loop).
    no_input: bool,
    /// Exit after the first pairing attempt instead of waiting for the next.
    once: bool,
}

fn options(args: &[String]) -> Res<Options> {
    let mut o = Options {
        port: dev_lan::DEFAULT_PORT,
        max_height: NATIVE,
        max_kbps: 20_000,
        start_kbps: 10_000,
        quality: QualityMode::QualityAuto,
        fps: 60,
        no_input: false,
        once: false,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--port" => o.port = val()?.parse()?,
            "--max-height" => o.max_height = val()?.parse()?,
            "--max-kbps" => o.max_kbps = val()?.parse()?,
            "--start-kbps" => o.start_kbps = val()?.parse()?,
            "--quality" => {
                o.quality = match val()?.as_str() {
                    "auto" => QualityMode::QualityAuto,
                    "clarity" => QualityMode::QualityClarity,
                    "smooth" => QualityMode::QualitySmooth,
                    q => {
                        return Err(
                            format!("unknown quality mode {q} (auto, clarity, smooth)").into()
                        );
                    }
                }
            }
            "--fps" => o.fps = val()?.parse()?,
            "--no-input" => o.no_input = true,
            "--once" => o.once = true,
            other => return Err(format!("unknown argument {other}").into()),
        }
    }
    Ok(o)
}

/// State shared with the capture thread.
struct Shared {
    started: AtomicBool,
    stop: AtomicBool,
    force_keyframe: AtomicBool,
    target_kbps: AtomicU32,
    /// Encoder bitrate ceiling: `--max-kbps`, lowered by the controller's
    /// `QualitySettings.max_bitrate_kbps`.
    max_kbps: AtomicU32,
    /// `--max-kbps`, the ceiling for `max_kbps`.
    cli_max_kbps: u32,
    /// Maximum encoded height chosen by the quality policy.
    max_height: AtomicU32,
    display_id: AtomicU32,
}

enum CaptureOut {
    Video(Vec<u8>, Duration),
    Shape {
        width: u32,
        height: u32,
        hotspot: (u32, u32),
        rgba: Vec<u8>,
    },
    Position {
        display_id: u32,
        x: u32,
        y: u32,
        visible: bool,
    },
    /// The secure desktop (UAC, lock screen) cannot be captured; sent on
    /// every failed attempt, the session rate-limits the notice.
    DesktopUnavailable,
    /// Capturing works again after `DesktopUnavailable`.
    DesktopAvailable,
}

enum InputJob {
    Cmd(InputCommand),
    ReleaseAll,
}

pub fn run(args: Vec<String>) -> Res<()> {
    let opt = options(&args)?;
    let listener = TcpListener::bind(("0.0.0.0", opt.port))?;
    println!(
        "
  Rapport agent (LAN development mode)"
    );
    println!("  listening on TCP port {}", opt.port);
    if opt.no_input {
        println!(
            "  input disabled (--no-input): the controller can only watch.
"
        );
    } else {
        println!(
            "  WARNING: whoever pairs can see and control this computer.
"
        );
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    loop {
        match serve_one(&opt, &listener, &rt) {
            Ok(()) => println!("  session ended."),
            Err(e) => println!("  session failed: {e}"),
        }
        if opt.once {
            return Ok(());
        }
        println!(
            "
  waiting for the next connection (Ctrl+C to quit)"
        );
    }
}

/// One pairing attempt and, if it succeeds, one session.
fn serve_one(opt: &Options, listener: &TcpListener, rt: &tokio::runtime::Runtime) -> Res<()> {
    // Listed per session: displays may have changed in between.
    let displays = list_displays()?;
    let primary = displays
        .iter()
        .find(|d| d.primary)
        .or(displays.first())
        .map_or(1, |d| d.display_id);

    let code = dev_lan::new_code()?;
    println!("  pairing code: {code}  (one attempt; a new code follows every attempt)\n");

    let start_kbps = opt.start_kbps.clamp(MIN_KBPS, opt.max_kbps.max(MIN_KBPS));
    let mut cfg = TransportConfig::new(Role::Agent);
    cfg.max_bitrate_bps = u64::from(opt.max_kbps) * 1000;
    cfg.initial_bitrate_bps = u64::from(start_kbps) * 1000;
    let (peer, events) = rt.block_on(Peer::new(cfg))?;
    let peer = Arc::new(peer);

    let paired = dev_lan::agent_accept(listener, &code, |offer| {
        rt.block_on(async {
            peer.accept_offer(offer).await.map_err(|e| e.to_string())?;
            peer.local_sdp_after_gathering(Duration::from_secs(10))
                .await
                .map_err(|e| e.to_string())
        })
    });
    // A failed attempt (wrong code, timeout, not a Rapport client) ends this
    // round; the caller shows a new code.
    let expected_fp = match paired
        .map_err(Into::into)
        .and_then(|offer| sdp_fingerprint(&offer).map_err(Into::into))
    {
        Ok(fp) => fp,
        Err(e) => {
            let _ = rt.block_on(peer.close());
            return Err(e);
        }
    };
    println!("  paired; connecting...");

    let shared = Arc::new(Shared {
        started: AtomicBool::new(false),
        stop: AtomicBool::new(false),
        force_keyframe: AtomicBool::new(true),
        target_kbps: AtomicU32::new((f64::from(start_kbps) * ENCODER_HEADROOM) as u32),
        max_kbps: AtomicU32::new(opt.max_kbps),
        cli_max_kbps: opt.max_kbps,
        max_height: AtomicU32::new(1080),
        display_id: AtomicU32::new(primary),
    });
    let mut policy = ResolutionPolicy::new(opt.max_height);
    policy.set_mode(opt.quality);
    shared
        .max_height
        .store(policy.update(Instant::now(), start_kbps), Ordering::Relaxed);
    let (cap_tx, cap_rx) = mpsc::unbounded_channel();
    let capture = spawn_capture(shared.clone(), opt.fps, cap_tx);
    let input = spawn_input(&displays);

    let result = rt.block_on(session_loop(
        peer.clone(),
        events,
        cap_rx,
        shared.clone(),
        input,
        displays,
        primary,
        expected_fp,
        policy,
        opt.no_input,
    ));
    shared.stop.store(true, Ordering::Relaxed);
    let _ = rt.block_on(peer.close());
    let _ = capture.join();
    result
}

#[allow(clippy::too_many_arguments)]
async fn session_loop(
    peer: Arc<Peer>,
    mut events: mpsc::Receiver<Event>,
    mut capture: mpsc::UnboundedReceiver<CaptureOut>,
    shared: Arc<Shared>,
    input: std::sync::mpsc::Sender<InputJob>,
    displays: Vec<DisplayInfo>,
    primary: u32,
    expected_fp: [u8; 32],
    mut policy: ResolutionPolicy,
    no_input: bool,
) -> Res<()> {
    let granted = if no_input {
        vec![Permission::View]
    } else {
        vec![Permission::View, Permission::Input]
    };
    let mut session = AgentSession::new(Instant::now(), displays, primary, granted);
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let mut last_report = Instant::now();
    let mut frames = 0u32;
    let mut bytes = 0usize;
    loop {
        tokio::select! {
            ev = events.recv() => {
                let Some(ev) = ev else { return Ok(()) };
                match ev {
                    Event::Connected => {
                        // The certificate must match the fingerprint from pairing.
                        peer.verify_remote_fingerprint(&expected_fp).await?;
                        println!("  connected (DTLS fingerprint verified)");
                    }
                    Event::Data { channel: Channel::Control, data } => {
                        let actions = session.on_control(Instant::now(), &data)?;
                        if run_actions(&peer, &shared, &input, &mut policy, actions).await? {
                            return Ok(());
                        }
                    }
                    Event::Data { channel: Channel::Input, data } => match session.on_input(Instant::now(), &data) {
                        Ok(actions) => {
                            if run_actions(&peer, &shared, &input, &mut policy, actions).await? {
                                return Ok(());
                            }
                        }
                        Err(e) => tracing::warn!("input dropped: {e}"),
                    },
                    Event::KeyframeRequested => {
                        tracing::debug!("keyframe requested by the controller");
                        shared.force_keyframe.store(true, Ordering::Relaxed);
                    }
                    Event::Disconnected | Event::Failed | Event::Closed => {
                        let _ = input.send(InputJob::ReleaseAll);
                        println!("  connection ended ({ev:?})");
                        return Ok(());
                    }
                    _ => {}
                }
            }
            out = capture.recv() => match out {
                Some(CaptureOut::Video(data, dur)) => {
                    frames += 1;
                    bytes += data.len();
                    if let Err(e) = peer.send_video(&data, dur).await {
                        tracing::warn!("send video: {e}");
                    }
                }
                Some(CaptureOut::Shape { width, height, hotspot, rgba }) => {
                    if let Some(o) = session.cursor_shape(width, height, hotspot, rgba) {
                        let _ = peer.send(o.channel, &o.data).await;
                    }
                }
                Some(CaptureOut::Position { display_id, x, y, visible }) => {
                    let o = session.cursor_position(display_id, x, y, visible);
                    let _ = peer.send(o.channel, &o.data).await;
                }
                Some(CaptureOut::DesktopUnavailable) => {
                    if let Some(o) = session.secure_desktop(Instant::now()) {
                        let _ = peer.send(o.channel, &o.data).await;
                    }
                }
                Some(CaptureOut::DesktopAvailable) => session.desktop_available(),
                None => return Ok(()),
            },
            _ = tick.tick() => {
                let actions = session.tick(Instant::now());
                if run_actions(&peer, &shared, &input, &mut policy, actions).await? {
                    return Ok(());
                }
                let bwe = peer.bandwidth_estimate_bps() as f64;
                let kbps = ((bwe * ENCODER_HEADROOM) / 1000.0) as u32;
                let max_kbps = shared.max_kbps.load(Ordering::Relaxed);
                shared.target_kbps.store(kbps.clamp(MIN_KBPS, max_kbps), Ordering::Relaxed);
                let height = policy.update(Instant::now(), (bwe / 1000.0) as u32);
                shared.max_height.store(height, Ordering::Relaxed);
                if last_report.elapsed() >= Duration::from_secs(5) {
                    let secs = last_report.elapsed().as_secs_f64();
                    println!(
                        "  {:.0} fps | {:.2} Mbps sent | estimate {:.2} Mbps | rtt {}",
                        f64::from(frames) / secs,
                        bytes as f64 * 8.0 / secs / 1e6,
                        bwe / 1e6,
                        session.rtt().map_or("-".into(), |r| format!("{} ms", r.as_millis())),
                    );
                    (frames, bytes, last_report) = (0, 0, Instant::now());
                }
            }
        }
    }
}

/// Executes session actions; returns true when the session is over.
async fn run_actions(
    peer: &Peer,
    shared: &Shared,
    input: &std::sync::mpsc::Sender<InputJob>,
    policy: &mut ResolutionPolicy,
    actions: Vec<AgentAction>,
) -> Res<bool> {
    for a in actions {
        match a {
            AgentAction::Send(o) => peer.send(o.channel, &o.data).await?,
            AgentAction::Inject(cmd) => {
                let _ = input.send(InputJob::Cmd(cmd));
            }
            AgentAction::ReleaseAll => {
                let _ = input.send(InputJob::ReleaseAll);
            }
            AgentAction::Started { display_id } => {
                shared.display_id.store(display_id, Ordering::Relaxed);
                shared.started.store(true, Ordering::Relaxed);
                println!("  session started, streaming display #{display_id}");
            }
            AgentAction::SelectDisplay(id) => {
                shared.display_id.store(id, Ordering::Relaxed);
                shared.force_keyframe.store(true, Ordering::Relaxed);
            }
            AgentAction::Quality(q) => {
                let mode = QualityMode::try_from(q.mode).unwrap_or(QualityMode::QualityAuto);
                if mode != QualityMode::Unspecified {
                    policy.set_mode(mode);
                    println!("  quality mode: {}", policy.mode().as_str_name());
                }
                // 0 means "no limit from the controller".
                let cap = match q.max_bitrate_kbps {
                    0 => shared.cli_max_kbps,
                    k => k.clamp(MIN_KBPS, shared.cli_max_kbps.max(MIN_KBPS)),
                };
                shared.max_kbps.store(cap, Ordering::Relaxed);
            }
            AgentAction::SessionLost => {
                println!("  session lost (no heartbeat for 3 s)");
                return Ok(true);
            }
            AgentAction::Hangup { reason } => {
                let name = ErrorCode::try_from(reason)
                    .map_or("unknown".into(), |c| c.as_str_name().to_owned());
                println!("  controller hung up ({name})");
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn list_displays() -> Res<Vec<DisplayInfo>> {
    // A short-lived capturer only to enumerate; the capture thread creates
    // its own (one duplication per display and process at a time).
    let cap = rapport_capture::windows::DxgiCapturer::new(None).map_err(|e| e.to_string())?;
    let list = cap.displays().map_err(|e| e.to_string())?;
    Ok(list
        .into_iter()
        .map(|d| DisplayInfo {
            display_id: d.id,
            name: d.name,
            x: d.x,
            y: d.y,
            width: d.width,
            height: d.height,
            scale_percent: d.scale_percent,
            primary: d.primary,
        })
        .collect())
}

fn spawn_input(displays: &[DisplayInfo]) -> std::sync::mpsc::Sender<InputJob> {
    let rects: Vec<DisplayRect> = displays
        .iter()
        .map(|d| DisplayRect {
            id: d.display_id,
            x: d.x,
            y: d.y,
            width: d.width,
            height: d.height,
        })
        .collect();
    let (tx, rx) = std::sync::mpsc::channel::<InputJob>();
    std::thread::spawn(move || {
        let Ok(mut inj) = rapport_input::create() else {
            tracing::error!("input injection unavailable");
            return;
        };
        inj.set_displays(&rects);
        for job in rx {
            let r = match job {
                InputJob::ReleaseAll => inj.release_all(),
                InputJob::Cmd(InputCommand::Key { hid_usage, down }) => inj.key(hid_usage, down),
                InputJob::Cmd(InputCommand::Text(t)) => inj.text(&t),
                InputJob::Cmd(InputCommand::Mouse(m)) => inj.mouse(m),
                InputJob::Cmd(InputCommand::SyncLocks(l)) => inj.sync_locks(l),
            };
            if let Err(e) = r {
                tracing::warn!("inject: {e}");
            }
        }
        // Channel closed: the session is over. The injector also releases
        // everything when dropped.
        let _ = inj.release_all();
    });
    tx
}

fn spawn_capture(
    shared: Arc<Shared>,
    fps: u32,
    tx: mpsc::UnboundedSender<CaptureOut>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        while !shared.started.load(Ordering::Relaxed) {
            if shared.stop.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if let Err(e) = capture_loop(&shared, fps, &tx) {
            tracing::error!("capture stopped: {e}");
        }
    })
}

fn capture_loop(shared: &Shared, fps: u32, tx: &mpsc::UnboundedSender<CaptureOut>) -> Res<()> {
    let frame_dur = Duration::from_secs_f64(1.0 / f64::from(fps.max(1)));
    // Windows shows the secure desktop (UAC, lock screen), which a process
    // in the user session cannot capture (stage 3 service).
    let mut secure_desktop = false;
    'display: while !shared.stop.load(Ordering::Relaxed) {
        let display_id = shared.display_id.load(Ordering::Relaxed);
        let max_height = shared.max_height.load(Ordering::Relaxed);
        let mut cap = rapport_capture::windows::DxgiCapturer::new(Some(display_id))
            .map_err(|e| e.to_string())?;
        let d = cap.display().clone();
        let (w, h) = EncoderConfig::fit(d.width, d.height, max_height);
        let mut kbps = shared
            .target_kbps
            .load(Ordering::Relaxed)
            .min(shared.max_kbps.load(Ordering::Relaxed));
        let cfg = EncoderConfig {
            codec: Codec::H264,
            width: w,
            height: h,
            fps,
            bitrate_kbps: kbps,
            keyframe_interval_s: 60,
        };
        let mut enc = rapport_encoder::windows::create(
            cap.device(),
            (d.width, d.height),
            cfg,
            Default::default(),
        )
        .map_err(|e| e.to_string())?;
        println!(
            "  capture #{} {}x{} -> {w}x{h} via {} ({kbps} kbps)",
            d.id,
            d.width,
            d.height,
            enc.name()
        );
        shared.force_keyframe.store(true, Ordering::Relaxed);
        let mut last = Instant::now() - frame_dur;
        // The most recent screen image, kept so a keyframe request or an
        // idle refresh can be answered while the screen does not change
        // (DXGI produces no frames then).
        let mut last_frame: Option<rapport_capture::Frame> = None;
        let mut last_change = Instant::now();
        let mut refresh_left = 0u32;
        // A new image arrived but has not been encoded yet (frame pacing).
        let mut pending = false;
        while !shared.stop.load(Ordering::Relaxed) {
            if shared.display_id.load(Ordering::Relaxed) != display_id
                || shared.max_height.load(Ordering::Relaxed) != max_height
            {
                continue 'display; // new display or resolution: rebuild
            }
            let c = match cap.capture(Duration::from_millis(10)) {
                Ok(c) => {
                    if secure_desktop {
                        secure_desktop = false;
                        tracing::info!("back on the normal desktop");
                        let _ = tx.send(CaptureOut::DesktopAvailable);
                        shared.force_keyframe.store(true, Ordering::Relaxed);
                    }
                    c
                }
                Err(CaptureError::DesktopUnavailable) => {
                    if !secure_desktop {
                        secure_desktop = true;
                        tracing::info!("secure desktop shown (UAC or lock screen): not capturable");
                    }
                    let _ = tx.send(CaptureOut::DesktopUnavailable);
                    std::thread::sleep(Duration::from_millis(200));
                    continue;
                }
                Err(e) => return Err(e.to_string().into()),
            };
            if let Some(s) = c.cursor_shape {
                let _ = tx.send(CaptureOut::Shape {
                    width: s.width,
                    height: s.height,
                    hotspot: (s.hotspot_x, s.hotspot_y),
                    rgba: s.rgba,
                });
            }
            if let Some(p) = c.cursor_position {
                let x = rapport_input::normalize(p.x.max(0) as u32, d.width);
                let y = rapport_input::normalize(p.y.max(0) as u32, d.height);
                let _ = tx.send(CaptureOut::Position {
                    display_id,
                    x,
                    y,
                    visible: p.visible,
                });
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
                // Nothing new on screen: encode the last image again only for
                // a keyframe request or a due idle refresh.
                let keyframe_due = shared.force_keyframe.load(Ordering::Relaxed);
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
            let target = shared
                .target_kbps
                .load(Ordering::Relaxed)
                .min(shared.max_kbps.load(Ordering::Relaxed));
            if target.abs_diff(kbps) * 10 > kbps {
                kbps = target;
                let _ = enc.set_bitrate(kbps);
            }
            let key = shared.force_keyframe.swap(false, Ordering::Relaxed);
            if key {
                // Refine the keyframe afterwards as well.
                refresh_left = IDLE_REFRESH_FRAMES;
            }
            match enc.encode(f, key) {
                Ok(Some(e)) => {
                    let _ = tx.send(CaptureOut::Video(e.data, frame_dur));
                }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn keeps_listening_unless_once_is_given() {
        assert!(!options(&args(&[])).map(|o| o.once).unwrap_or(true));
        assert!(options(&args(&["--once"])).map(|o| o.once).unwrap_or(false));
    }

    #[test]
    fn unknown_or_incomplete_arguments_are_rejected() {
        assert!(options(&args(&["--forever"])).is_err());
        assert!(options(&args(&["--port"])).is_err());
        assert!(options(&args(&["--port", "x"])).is_err());
    }
}
