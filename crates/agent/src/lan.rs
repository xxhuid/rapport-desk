//! LAN development mode (stage 1): serves one session at a time and keeps
//! listening afterwards, with a new one-time pairing code for each attempt
//! (`--once`: exit after the first session).
//!
//! Uses the stage 2 building blocks (`docs/stage2-agent-design.md` §7.3):
//! the picture comes from [`MediaPipeline`] and input goes through the
//! [`InputArbiter`], so the LAN test exercises them on real machines.
//!
//! Threads:
//! * async runtime: transport events, session state machine, sending;
//! * capture thread (pipeline): DXGI capture + encode, COM objects stay on it;
//! * input thread: owns the SendInput injector (text input sleeps).

use rapport_crypto::SessionId;
use rapport_input::DisplayRect;
use rapport_protocol::Channel;
use rapport_protocol::v1::{DisplayInfo, ErrorCode, Permission, QualityMode, TrustOutcome};
use rapport_session::agent::InputCommand;
use rapport_session::dev_lan;
use rapport_session::log_limit::LogLimit;
use rapport_session::{AgentAction, AgentSession};
use rapport_transport::{Event, Peer, Role, TransportConfig, sdp_fingerprint};
use std::net::TcpListener;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

use crate::media::quality::NATIVE;
use crate::media::windows::DxgiSource;
use crate::media::{DesktopState, MIN_KBPS, MediaEvent, MediaPipeline, StreamLimits, Subscription};
use crate::sessions::arbiter::{InputArbiter, Verdict};

type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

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
    let fps = opt.fps;
    let pipeline = MediaPipeline::new(move || Box::new(DxgiSource::new(fps)));
    loop {
        match serve_one(&opt, &listener, &rt, &pipeline) {
            Ok(()) => println!("  session ended."),
            Err(e) => println!("  session failed: {e}"),
        }
        if let Some(mb) = crate::media::windows::private_memory_mb() {
            println!("  agent memory: {mb} MB");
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
fn serve_one(
    opt: &Options,
    listener: &TcpListener,
    rt: &tokio::runtime::Runtime,
    pipeline: &MediaPipeline,
) -> Res<()> {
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

    let granted = if opt.no_input {
        vec![Permission::View]
    } else {
        vec![Permission::View, Permission::Input]
    };
    let mut lan = LanSession {
        id: SessionId::random()?,
        peer: peer.clone(),
        pipeline,
        limits: StreamLimits {
            max_kbps: opt.max_kbps,
            start_kbps,
            max_height: opt.max_height,
            quality: opt.quality,
        },
        session: AgentSession::new(Instant::now(), displays.clone(), primary, granted),
        media: None,
        arbiter: InputArbiter::new(),
        input: spawn_input(&displays),
        secure_desktop: false,
        started: None,
    };
    let result = rt.block_on(lan.run(events, expected_fp));
    if lan.arbiter.release(lan.id) {
        let _ = lan.input.send(InputJob::ReleaseAll);
    }
    // Unsubscribing stops the capture thread until the next session.
    lan.media = None;
    let _ = rt.block_on(peer.close());
    result
}

struct LanSession<'a> {
    id: SessionId,
    peer: Arc<Peer>,
    pipeline: &'a MediaPipeline,
    limits: StreamLimits,
    session: AgentSession,
    /// Subscribed once the controller's hello started the session.
    media: Option<Subscription>,
    arbiter: InputArbiter,
    input: std::sync::mpsc::Sender<InputJob>,
    secure_desktop: bool,
    /// Set when the session starts, until the first video frame goes out.
    started: Option<Instant>,
}

/// The next media event, or never while not subscribed.
async fn next_media(media: &mut Option<Subscription>) -> Option<MediaEvent> {
    match media {
        Some(m) => m.next().await,
        None => std::future::pending().await,
    }
}

impl LanSession<'_> {
    async fn run(&mut self, mut events: mpsc::Receiver<Event>, expected_fp: [u8; 32]) -> Res<()> {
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
                            self.peer.verify_remote_fingerprint(&expected_fp).await?;
                            println!("  connected (DTLS fingerprint verified)");
                        }
                        Event::Data { channel: Channel::Control, data } => {
                            let actions = self.session.on_control(Instant::now(), &data)?;
                            if self.run_actions(actions).await? {
                                return Ok(());
                            }
                        }
                        Event::Data { channel: Channel::Input, data } => {
                            match self.session.on_input(Instant::now(), &data) {
                                Ok(actions) => {
                                    if self.run_actions(actions).await? {
                                        return Ok(());
                                    }
                                }
                                Err(e) => tracing::warn!("input dropped: {e}"),
                            }
                        }
                        Event::KeyframeRequested => {
                            tracing::debug!("keyframe requested by the controller");
                            if let Some(m) = &self.media {
                                m.request_keyframe();
                            }
                        }
                        Event::Disconnected | Event::Failed | Event::Closed => {
                            println!("  connection ended ({ev:?})");
                            return Ok(());
                        }
                        _ => {}
                    }
                }
                out = next_media(&mut self.media) => match out {
                    Some(MediaEvent::Video(f)) => {
                        if let Some(t) = self.started.take() {
                            println!("  first frame sent {} ms after the session started", t.elapsed().as_millis());
                        }
                        frames += 1;
                        bytes += f.data.len();
                        if let Err(e) = self.peer.send_video(&f.data, f.duration).await {
                            tracing::warn!("send video: {e}");
                        }
                    }
                    Some(MediaEvent::CursorShape(s)) => {
                        if let Some(o) =
                            self.session.cursor_shape(s.width, s.height, s.hotspot, s.rgba.to_vec())
                        {
                            let _ = self.peer.send(o.channel, &o.data).await;
                        }
                    }
                    Some(MediaEvent::CursorPos(p)) => {
                        let o = self.session.cursor_position(p.display_id, p.x, p.y, p.visible);
                        let _ = self.peer.send(o.channel, &o.data).await;
                    }
                    Some(MediaEvent::Desktop(DesktopState::Secure)) => {
                        self.secure_desktop = true;
                        self.secure_desktop_notice().await;
                    }
                    Some(MediaEvent::Desktop(DesktopState::Available)) => {
                        self.secure_desktop = false;
                        self.session.desktop_available();
                    }
                    None => return Err("capture stopped".into()),
                },
                _ = tick.tick() => {
                    let now = Instant::now();
                    let mut actions = match self.peer.traffic().await {
                        Some(t) => self.session.on_traffic(now, t.bytes, t.checks),
                        None => Vec::new(),
                    };
                    actions.extend(self.session.tick(now));
                    if self.run_actions(actions).await? {
                        return Ok(());
                    }
                    if self.secure_desktop {
                        // Repeated at the session's own rate while it lasts.
                        self.secure_desktop_notice().await;
                    }
                    let bwe = self.peer.bandwidth_estimate_bps() as f64;
                    if let Some(m) = &self.media {
                        m.update_bandwidth(now, (bwe / 1000.0) as u32);
                    }
                    if last_report.elapsed() >= Duration::from_secs(5) {
                        let secs = last_report.elapsed().as_secs_f64();
                        println!(
                            "  {:.0} fps | {:.2} Mbps sent | estimate {:.2} Mbps | rtt {}",
                            f64::from(frames) / secs,
                            bytes as f64 * 8.0 / secs / 1e6,
                            bwe / 1e6,
                            self.session
                                .rtt()
                                .map_or("-".into(), |r| format!("{} ms", r.as_millis())),
                        );
                        (frames, bytes, last_report) = (0, 0, Instant::now());
                    }
                }
            }
        }
    }

    async fn secure_desktop_notice(&mut self) {
        if let Some(o) = self.session.secure_desktop(Instant::now()) {
            let _ = self.peer.send(o.channel, &o.data).await;
        }
    }

    /// Executes session actions; returns true when the session is over.
    async fn run_actions(&mut self, actions: Vec<AgentAction>) -> Res<bool> {
        for a in actions {
            match a {
                AgentAction::Send(o) => self.peer.send(o.channel, &o.data).await?,
                AgentAction::Inject(cmd) => {
                    match self.arbiter.on_remote_input(self.id, &cmd, Instant::now()) {
                        Verdict::Inject { release_first } => {
                            if release_first {
                                let _ = self.input.send(InputJob::ReleaseAll);
                            }
                            let _ = self.input.send(InputJob::Cmd(cmd));
                        }
                        // Only one session here; local input priority comes
                        // with the stage 3 hooks.
                        Verdict::Drop { refusal, .. } => {
                            tracing::debug!("input dropped: {refusal:?}");
                        }
                    }
                }
                AgentAction::ReleaseAll => {
                    if self.arbiter.on_release_all(self.id) {
                        let _ = self.input.send(InputJob::ReleaseAll);
                    }
                }
                AgentAction::Started { display_id } => {
                    self.started = Some(Instant::now());
                    self.media = Some(self.pipeline.subscribe(
                        display_id,
                        self.limits,
                        Instant::now(),
                    ));
                    println!("  session started, streaming display #{display_id}");
                }
                // The LAN test has no signaling, so no ICE restart: the
                // session waits up to 40 s for the path to come back by itself.
                AgentAction::Interrupted(cause) => {
                    self.media = None;
                    println!("  connection interrupted ({cause}), waiting (up to 40 s)");
                }
                AgentAction::Resumed => {
                    let m = self.pipeline.subscribe(
                        self.session.active_display(),
                        self.limits,
                        Instant::now(),
                    );
                    m.request_keyframe();
                    self.media = Some(m);
                    println!("  connection back, streaming again");
                }
                AgentAction::SelectDisplay(id) => {
                    if let Some(m) = &self.media {
                        m.select_display(id);
                    }
                }
                AgentAction::Quality(q) => {
                    let mode = QualityMode::try_from(q.mode).unwrap_or(QualityMode::QualityAuto);
                    if let Some(m) = &self.media {
                        m.set_quality(mode, q.max_bitrate_kbps);
                        println!("  quality mode: {}", m.quality_mode().as_str_name());
                    }
                }
                // The LAN test has no controller list: nobody can be trusted.
                AgentAction::TrustRequest { .. } | AgentAction::TrustRemoveSelf => {
                    for a in self.session.trust_answer(TrustOutcome::TrustNotAllowed) {
                        if let AgentAction::Send(o) = a {
                            self.peer.send(o.channel, &o.data).await?;
                        }
                    }
                }
                AgentAction::SessionLost => {
                    println!("  session lost");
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
}

fn list_displays() -> Res<Vec<DisplayInfo>> {
    // Enumerated without a capturer: the previous session's capture thread
    // may still hold the display's duplication (one per display and process),
    // and a second one fails with E_INVALIDARG (field report).
    let list = rapport_capture::windows::list_displays().map_err(|e| e.to_string())?;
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
        let mut failures = LogLimit::default();
        for job in rx {
            let r = match job {
                InputJob::ReleaseAll => inj.release_all(),
                InputJob::Cmd(InputCommand::Key { hid_usage, down }) => inj.key(hid_usage, down),
                InputJob::Cmd(InputCommand::Text(t)) => inj.text(&t),
                InputJob::Cmd(InputCommand::Mouse(m)) => inj.mouse(m),
                InputJob::Cmd(InputCommand::SyncLocks(l)) => inj.sync_locks(l),
            };
            if let Err(e) = r
                && let Some(more) = failures.check(Instant::now(), &e.to_string())
            {
                tracing::warn!("inject: {e}{more}");
            }
        }
        // Channel closed: the session is over. The injector also releases
        // everything when dropped.
        let _ = inj.release_all();
    });
    tx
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
