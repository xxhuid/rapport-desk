//! A remote-control session once its connection is up
//! (`docs/stage2-client-design.md` §9): video window, rendering, input and
//! the session protocol. How the connection was made (the signaling flow
//! of `rapport-controller`, or the `dev_lan` pairing) ends at [`run`].
//!
//! Every session has its own network task (on Tauri's tokio runtime), its
//! own render thread with its own decoder, and its own video window on the
//! main (UI) thread. Nothing here assumes there is only one session.

use crate::commands::{Client, Failure, Reason, internal, session_hex};
use crate::video;
use rapport_controller::{LocalSession, RecoveryError, Restarter};
use rapport_crypto::SessionId;
use rapport_input::MouseButton;
use rapport_protocol::Channel;
use rapport_protocol::v1::{ErrorCode, NoticeKind, PathReport, PathType, Permission, QualityMode};
use rapport_session::path::{PathLog, Rates, combined_path};
use rapport_session::{Cause, ControllerEvent, ControllerSession};
use rapport_transport::{Event, Peer};
use serde::Serialize;
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::{mpsc, oneshot};

/// UI thread -> network task.
pub enum ToNet {
    Key { hid: u32, down: bool },
    Move { x: u32, y: u32 },
    Button { button: MouseButton, down: bool },
    Wheel { dx: i32, dy: i32 },
    ReleaseAll,
    RequestKeyframe,
    Quality(QualityMode),
    Hangup,
}

/// UI event ([`SecureDesktop`]): the agent shows the secure desktop (UAC
/// prompt, lock screen), which it cannot capture or control, or video
/// resumed.
pub const SECURE_DESKTOP_EVENT: &str = "secure-desktop";
/// UI event ([`Recovering`]): the connection broke and is being restored
/// (design §5.2), once a second while it lasts, then once with `active`
/// false.
pub const RECOVERING_EVENT: &str = "recovering";
/// UI event ([`InputHeld`]): the connection is up but the agent does not
/// answer, so keys, clicks and the wheel are not sent (design §13.12).
pub const INPUT_HELD_EVENT: &str = "input-held";
/// UI event ([`Stats`]), once a second per session.
pub const STATS_EVENT: &str = "stats";
/// UI event ([`Ended`]): the session ended by itself (not by `disconnect`).
pub const ENDED_EVENT: &str = "session-ended";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecureDesktop {
    pub session: String,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Recovering {
    pub session: String,
    pub active: bool,
    pub elapsed_s: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InputHeld {
    pub session: String,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Ended {
    pub session: String,
    pub failure: Failure,
}

/// Network task -> render thread.
pub enum ToRender {
    Video(Vec<u8>),
    StreamHint(u32, u32),
    Rtt(Option<Duration>),
    Path(PathView),
}

/// The path as the window shows it (design §4.4): the slower of ours and
/// the agent's.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PathView {
    /// `lan`, `direct-v6`, `direct-v4` or `relay`.
    pub kind: &'static str,
    /// For `relay`: `udp`, `tcp` or `tls`.
    pub transport: Option<&'static str>,
    /// `TurnServer.region` of the relay, empty when unknown.
    pub region: String,
    pub loss_permille: u32,
}

impl PathView {
    pub fn new(path: PathType, region: String, loss_permille: u32) -> Option<Self> {
        let (kind, transport) = match path {
            PathType::Unspecified => return None,
            PathType::PathLan => ("lan", None),
            PathType::PathDirectV6 => ("direct-v6", None),
            PathType::PathDirectV4 => ("direct-v4", None),
            PathType::PathRelayUdp => ("relay", Some("udp")),
            PathType::PathRelayTcp => ("relay", Some("tcp")),
            PathType::PathRelayTls => ("relay", Some("tls")),
        };
        Some(Self {
            kind,
            transport,
            region,
            loss_permille,
        })
    }
}

/// Remote video size packed as `width << 32 | height`, shared with the
/// input code for coordinate mapping.
#[derive(Clone, Default)]
pub struct VideoSize(Arc<AtomicU64>);

impl VideoSize {
    pub fn get(&self) -> (u32, u32) {
        let v = self.0.load(Ordering::Relaxed);
        if v == 0 {
            (1920, 1080)
        } else {
            ((v >> 32) as u32, v as u32)
        }
    }

    pub fn set(&self, (w, h): (u32, u32)) {
        self.0
            .store((u64::from(w) << 32) | u64::from(h), Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Stats {
    pub session: String,
    pub width: u32,
    pub height: u32,
    pub fps: f64,
    pub rtt_ms: Option<u64>,
    pub hardware_decode: bool,
    pub path: Option<PathView>,
}

/// Handle kept in the client's session table while a session runs.
pub struct Active {
    net: mpsc::UnboundedSender<ToNet>,
    done: oneshot::Receiver<()>,
}

impl Active {
    /// Passes a request from the UI to the network task.
    pub fn send(&self, msg: ToNet) {
        let _ = self.net.send(msg);
    }

    /// Ends the session from this side and waits for the cleanup.
    pub async fn hang_up(self) {
        let _ = self.net.send(ToNet::Hangup);
        let _ = tokio::time::timeout(Duration::from_secs(3), self.done).await;
    }
}

/// Takes over a connected peer: creates the session's video window and
/// render thread, adds the session to the client's table and starts its
/// network task.
///
/// * `early`: transport events that arrived before the connection was
///   verified, handled first, in order;
/// * `expected_fp`: the agent's DTLS fingerprint to check on `Connected`,
///   when the caller has not checked it already (`dev_lan`);
/// * `signal`: the session at the local agent (signaling flow), told when
///   the session ends and closed with it.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    app: AppHandle,
    session: SessionId,
    peer: Arc<Peer>,
    events: mpsc::Receiver<Event>,
    early: Vec<Event>,
    expected_fp: Option<[u8; 32]>,
    signal: Option<LocalSession>,
    recovery: Option<Restarter>,
    view_only: bool,
) -> Result<(), Failure> {
    let events = with_early(early, events);
    let (net_tx, net_rx) = mpsc::unbounded_channel();
    let size = VideoSize::default();

    // The video window must be created on the UI thread.
    let window = app
        .get_webview_window("main")
        .ok_or_else(|| internal("main window missing"))?;
    let parent = window.hwnd().map_err(internal)?.0 as isize;
    let (tx, rx) = oneshot::channel();
    {
        let (net, size) = (net_tx.clone(), size.clone());
        app.run_on_main_thread(move || {
            let _ = tx.send(video::create(session, parent, net, view_only, size).map_err(internal));
        })
        .map_err(internal)?;
    }
    let hwnd = rx.await.map_err(internal)??;

    let (render_tx, render_rx) = std::sync::mpsc::channel();
    let renderer = {
        let (app, net, size) = (app.clone(), net_tx.clone(), size.clone());
        std::thread::Builder::new()
            .name("rapport-render".into())
            .spawn(move || video::render_loop(session, hwnd, render_rx, net, size, app))
    };
    let renderer = match renderer {
        Ok(r) => r,
        Err(e) => {
            let _ = app.run_on_main_thread(move || video::destroy(session));
            return Err(internal(e));
        }
    };

    let (done_tx, done_rx) = oneshot::channel();
    // In the table before the task starts, so a session that fails at once
    // is still removed from it.
    if let Some(state) = app.try_state::<Client>()
        && let Ok(mut sessions) = state.sessions.lock()
    {
        sessions.insert(
            session,
            Active {
                net: net_tx.clone(),
                done: done_rx,
            },
        );
    }
    tauri::async_runtime::spawn(async move {
        let ctx = Ctx {
            app: &app,
            session,
            peer: &peer,
            to_render: &render_tx,
        };
        let mut signal = signal;
        let mut recovery = recovery;
        let failure = net_loop(
            &ctx,
            events,
            net_rx,
            expected_fp,
            &mut signal,
            &mut recovery,
        )
        .await;
        let _ = peer.close().await;
        if let Some(s) = signal {
            match &failure {
                // We hung up: the agent heard it on the control channel;
                // signaling cleans up its side too (design §6.6).
                None => s.hang_up(ErrorCode::EndedByPeer).await,
                // Not recovered in time: the agent may not hear it either
                // (recovery design §5.2 step 7).
                Some(f) if f.reason == Reason::SessionLost.code() => {
                    s.hang_up(ErrorCode::SessionTimeout).await
                }
                Some(_) => s.close().await,
            }
        }
        // Stop the renderer before its window disappears.
        drop(render_tx);
        let _ = tokio::task::spawn_blocking(move || renderer.join()).await;
        let _ = app.run_on_main_thread(move || video::destroy(session));
        if let Some(f) = failure {
            tracing::info!("session ended: {:?} {:?}", f.reason, f.detail);
            if let Some(state) = app.try_state::<Client>()
                && let Ok(mut sessions) = state.sessions.lock()
            {
                sessions.remove(&session);
            }
            let _ = app.emit(
                ENDED_EVENT,
                Ended {
                    session: session_hex(&session),
                    failure: f,
                },
            );
        } else {
            tracing::info!("session ended locally");
        }
        let _ = done_tx.send(());
    });
    Ok(())
}

/// Events that came before the session took over, then the rest.
fn with_early(early: Vec<Event>, mut events: mpsc::Receiver<Event>) -> mpsc::Receiver<Event> {
    if early.is_empty() {
        return events;
    }
    let (tx, rx) = mpsc::channel(1024);
    tauri::async_runtime::spawn(async move {
        for e in early {
            if tx.send(e).await.is_err() {
                return;
            }
        }
        while let Some(e) = events.recv().await {
            if tx.send(e).await.is_err() {
                return;
            }
        }
    });
    rx
}

/// Why the agent ended the session, as the UI shows it (design §6.8).
fn hangup_failure(reason: i32) -> Failure {
    match ErrorCode::try_from(reason) {
        Ok(ErrorCode::InUseByOther) => {
            Failure::connect(&rapport_controller::ConnectError::InUseByOther)
        }
        Ok(ErrorCode::EndedByLocalUser) => {
            Failure::connect(&rapport_controller::ConnectError::EndedByRemoteUser)
        }
        Ok(ErrorCode::TakenOver) => Failure::new(Reason::TakenOver),
        Ok(c) => Failure::with(Reason::Hangup, c.as_str_name()),
        Err(_) => Failure::with(Reason::Hangup, format!("code {reason}")),
    }
}

/// The next message for the session at the local agent; never, without
/// one. After authentication those messages change nothing: the control
/// channel decides (protocol §6.8).
async fn from_signal(signal: &mut Option<LocalSession>) -> Option<rapport_controller::Inbound> {
    match signal {
        Some(s) => s.recv().await,
        None => std::future::pending().await,
    }
}

/// What the network task needs besides its channels.
struct Ctx<'a> {
    app: &'a AppHandle,
    session: SessionId,
    peer: &'a Peer,
    to_render: &'a std::sync::mpsc::Sender<ToRender>,
}

impl Ctx<'_> {
    fn recovering(&self, active: bool, elapsed: Duration) {
        let _ = self.app.emit(
            RECOVERING_EVENT,
            Recovering {
                session: session_hex(&self.session),
                active,
                elapsed_s: elapsed.as_secs(),
            },
        );
    }

    /// The session layer's messages, `Interrupted` and `Resumed` (design
    /// §5.2); the rest is the caller's.
    async fn on_recovery(&self, e: &ControllerEvent, recovery: &mut Option<Restarter>) {
        match e {
            ControllerEvent::Send(o) => {
                let _ = self.peer.send(o.channel, &o.data).await;
            }
            ControllerEvent::Interrupted(_) => {
                if let Some(r) = recovery {
                    r.begin(Instant::now());
                }
                self.recovering(true, Duration::ZERO);
            }
            ControllerEvent::Resumed => {
                let attempts = recovery.as_mut().and_then(Restarter::end);
                tracing::info!(
                    "connection recovered after {} ICE restart(s)",
                    attempts.unwrap_or(0)
                );
                let _ = self.peer.request_keyframe().await;
                self.recovering(false, Duration::ZERO);
            }
            _ => {}
        }
    }

    fn secure_desktop(&self, active: bool) {
        let _ = self.app.emit(
            SECURE_DESKTOP_EVENT,
            SecureDesktop {
                session: session_hex(&self.session),
                active,
            },
        );
    }

    fn input_held(&self, active: bool) {
        let _ = self.app.emit(
            INPUT_HELD_EVENT,
            InputHeld {
                session: session_hex(&self.session),
                active,
            },
        );
    }
}

/// No input while the connection is down: keys are released at the agent
/// and not replayed (recovery design §5.2 step 1). While it is up but the
/// agent does not answer, only the pointer still moves (§13.12).
fn held_back(msg: &ToNet, recovering: bool, input_held: bool) -> bool {
    match msg {
        ToNet::Move { .. } => recovering,
        ToNet::Key { .. } | ToNet::Button { .. } | ToNet::Wheel { .. } => recovering || input_held,
        _ => false,
    }
}

/// Writes why the connection counts as broken (recovery design §13.6): no
/// addresses, only the kind of path.
fn log_interruption(
    evs: &[ControllerEvent],
    session: &ControllerSession,
    path_log: &PathLog,
    now: Instant,
) {
    for e in evs {
        if let ControllerEvent::Interrupted(cause) = e {
            tracing::info!(
                "connection interrupted ({cause}; {}; {})",
                session.silence(now),
                path_log.latest()
            );
        }
    }
}

/// Runs until the session ends; `None` means we hung up ourselves.
async fn net_loop(
    ctx: &Ctx<'_>,
    mut events: mpsc::Receiver<Event>,
    mut from_ui: mpsc::UnboundedReceiver<ToNet>,
    expected_fp: Option<[u8; 32]>,
    signal: &mut Option<LocalSession>,
    recovery: &mut Option<Restarter>,
) -> Option<Failure> {
    let (peer, to_render, session_id) = (ctx.peer, ctx.to_render, ctx.session);
    let mut session =
        ControllerSession::new(Instant::now(), vec![Permission::View, Permission::Input], 0);
    let mut active_display = 1u32;
    // The agent shows the secure desktop (UAC, lock screen) and sends no
    // video; the UI shows a banner until video resumes.
    let mut secure_desktop = false;
    // What the UI was told: input is held back without a recovery, which
    // has a banner of its own.
    let mut held_shown = false;
    let mut sent_shapes: HashSet<u32> = HashSet::new();
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let mut last_rtt = Instant::now();
    let mut rates = Rates::default();
    let mut path_log = PathLog::new(Instant::now());
    loop {
        tokio::select! {
            ev = events.recv() => {
                let Some(ev) = ev else { return Some(Failure::new(Reason::ConnectionLost)) };
                match ev {
                    Event::Connected => {
                        if let Some(fp) = expected_fp {
                            if let Err(e) = peer.verify_remote_fingerprint(&fp).await {
                                return Some(Failure::with(Reason::Security, e));
                            }
                            tracing::info!("connected (DTLS fingerprint verified)");
                        }
                        // The end of an ICE restart (design §12.12); not if
                        // the next one already began.
                        if peer.has_path().await {
                            for e in session.reconnected(Instant::now()) {
                                ctx.on_recovery(&e, recovery).await;
                            }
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
                                ControllerEvent::Ready { displays, active_display: a, granted } => {
                                    active_display = a;
                                    let (w, h) = displays.iter().find(|d| d.display_id == a).map_or((1920, 1080), |d| (d.width, d.height));
                                    tracing::info!("session ready: remote display {w}x{h}, permissions {granted:?}");
                                    let _ = to_render.send(ToRender::StreamHint(w, h));
                                }
                                ControllerEvent::Notice { kind } => {
                                    let name = NoticeKind::try_from(kind).map_or("unknown".into(), |k| k.as_str_name().to_owned());
                                    // Repeated every 2 s while it lasts.
                                    if kind == NoticeKind::PeerSecureDesktop as i32 {
                                        if !secure_desktop {
                                            tracing::info!("notice from agent: {name}");
                                            secure_desktop = true;
                                            ctx.secure_desktop(true);
                                        }
                                    } else {
                                        tracing::info!("notice from agent: {name}");
                                    }
                                }
                                ControllerEvent::Hangup { reason } => return Some(hangup_failure(reason)),
                                ControllerEvent::SessionLost => return Some(Failure::new(Reason::SessionLost)),
                                e => ctx.on_recovery(&e, recovery).await,
                            }
                        }
                    }
                    Event::Data { channel: Channel::Cursor, data } => {
                        if let Ok(Some(ControllerEvent::Cursor { visible, shape_id, .. })) = session.on_cursor(&data) {
                            if !sent_shapes.contains(&shape_id)
                                && let Some(s) = session.cursor_shape(shape_id)
                            {
                                sent_shapes.insert(shape_id);
                                let shape = video::CursorShape {
                                    id: shape_id,
                                    width: s.width,
                                    height: s.height,
                                    hotspot: (s.hotspot_x, s.hotspot_y),
                                    rgba: s.rgba.clone(),
                                };
                                let _ = ctx.app.run_on_main_thread(move || video::add_cursor(session_id, &shape));
                            }
                            let _ = ctx.app.run_on_main_thread(move || video::set_cursor(session_id, shape_id, visible));
                        }
                    }
                    Event::VideoFrame { data, .. } => {
                        if secure_desktop {
                            // Video only flows again once the agent can
                            // capture; a stray late frame hides the banner
                            // until the next notice at most 2 s later.
                            tracing::info!("video resumed after the secure desktop");
                            secure_desktop = false;
                            ctx.secure_desktop(false);
                        }
                        let _ = to_render.send(ToRender::Video(data));
                    }
                    Event::VideoLoss => {
                        // The transport already asked for a keyframe and holds
                        // frames back until it arrives.
                        tracing::debug!("video packets lost; waiting for a keyframe");
                    }
                    // Often back within a second by itself; the session
                    // decides (design §5.1, §13.3).
                    Event::Disconnected => tracing::debug!("ICE disconnected"),
                    Event::Failed => {
                        let now = Instant::now();
                        let evs = session.interrupt(now, Cause::IceFailed);
                        if evs.is_empty() && session.recovering_since().is_none() {
                            // Not started yet: nothing to recover (review of
                            // PR #68, finding 4).
                            return Some(Failure::with(Reason::ConnectionLost, "Failed"));
                        }
                        log_interruption(&evs, &session, &path_log, now);
                        for e in evs {
                            if e == ControllerEvent::SessionLost {
                                return Some(Failure::new(Reason::SessionLost));
                            }
                            ctx.on_recovery(&e, recovery).await;
                        }
                    }
                    Event::Closed => {
                        return Some(Failure::with(Reason::ConnectionLost, format!("{ev:?}")));
                    }
                    // Candidates of an ICE restart (the first ones went with
                    // the connection setup).
                    Event::LocalCandidate(c) => {
                        if let (Some(r), Some(s)) = (recovery.as_mut(), signal.as_mut())
                            && let Err(e) = r.on_local_candidate(c, s).await
                        {
                            return Some(Failure::with(Reason::Internal, e.to_string()));
                        }
                    }
                    Event::GatheringComplete => {
                        if let (Some(r), Some(s)) = (recovery.as_mut(), signal.as_mut())
                            && let Err(e) = r.on_gathering_complete(s).await
                        {
                            return Some(Failure::with(Reason::Internal, e.to_string()));
                        }
                    }
                    _ => {}
                }
            }
            msg = from_ui.recv() => {
                // All senders gone: the client is shutting down.
                let msg = msg?;
                if held_back(&msg, session.recovering_since().is_some(), session.input_held()) {
                    continue;
                }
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
                    ToNet::Quality(mode) => session.quality(mode),
                    ToNet::Hangup => {
                        let o = session.hangup(ErrorCode::EndedByPeer as i32);
                        let _ = peer.send(o.channel, &o.data).await;
                        // Give the hangup message a moment to leave.
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        return None;
                    }
                };
                let _ = peer.send(out.channel, &out.data).await;
            }
            msg = from_signal(signal) => {
                let Some(msg) = msg else {
                    // The agent link is gone: the session itself goes on,
                    // without ICE restarts.
                    tracing::info!("session continues without the local agent");
                    *signal = None;
                    continue;
                };
                if let Some(r) = recovery.as_mut()
                    && let Err(e) = r.on_inbound(peer, msg).await
                {
                    return Some(match e {
                        RecoveryError::Security(why) => {
                            tracing::warn!("security: {why}");
                            Failure::with(Reason::Security, why)
                        }
                        e => Failure::with(Reason::Internal, e.to_string()),
                    });
                }
            }
            _ = tick.tick() => {
                let now = Instant::now();
                if let Some(t) = peer.traffic().await {
                    session.on_traffic(now, t.bytes, t.checks);
                }
                let evs = session.tick(now);
                log_interruption(&evs, &session, &path_log, now);
                for e in evs {
                    match e {
                        ControllerEvent::SessionLost => return Some(Failure::new(Reason::SessionLost)),
                        e => ctx.on_recovery(&e, recovery).await,
                    }
                }
                let held = session.input_held() && session.recovering_since().is_none();
                if held != held_shown {
                    held_shown = held;
                    ctx.input_held(held);
                }
                let now = Instant::now();
                if let Some(since) = session.recovering_since() {
                    if let (Some(r), Some(s)) = (recovery.as_mut(), signal.as_mut()) {
                        match r.tick(now, peer, s).await {
                            Ok(true) => session.restart_sent(),
                            Ok(false) => {}
                            Err(e) => return Some(Failure::with(Reason::Internal, e.to_string())),
                        }
                    }
                    if last_rtt.elapsed() >= Duration::from_secs(1) {
                        ctx.recovering(true, now.saturating_duration_since(since));
                    }
                }
                if last_rtt.elapsed() >= Duration::from_secs(1) {
                    last_rtt = Instant::now();
                    let _ = to_render.send(ToRender::Rtt(session.rtt()));
                }
                let now = Instant::now();
                if session.path_report_due(now) {
                    let s = peer.link_stats().await;
                    let r = rates.update(
                        now,
                        s.bytes_received,
                        s.video_packets_received,
                        s.video_packets_lost,
                    );
                    if let (Some(path), Some((kbps, loss))) = (s.path, r) {
                        let rtt = session.rtt().map(|d| d.as_millis()).or(path.rtt_ms.map(u128::from));
                        let report = PathReport {
                            path: path.path as i32,
                            relay_region: path.relay_region,
                            rtt_ms: rtt.map_or(0, |ms| u32::try_from(ms).unwrap_or(u32::MAX)),
                            loss_permille: loss,
                            bitrate_kbps: kbps,
                        };
                        let (shown, region) = combined_path(&report, session.peer_path());
                        let mut logged = report.clone();
                        (logged.path, logged.relay_region) = (shown as i32, region.clone());
                        for line in path_log.record(now, &logged, &path.candidates) {
                            tracing::info!("{line}");
                        }
                        if let Some(v) = PathView::new(shown, region, loss) {
                            let _ = to_render.send(ToRender::Path(v));
                        }
                        let o = session.path_report(report);
                        let _ = peer.send(o.channel, &o.data).await;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn video_size_round_trips_and_has_a_default() {
        let s = VideoSize::default();
        assert_eq!(s.get(), (1920, 1080));
        s.set((3840, 2160));
        assert_eq!(s.get(), (3840, 2160));
    }

    #[test]
    fn only_the_pointer_moves_while_the_agent_does_not_answer() {
        let key = ToNet::Key { hid: 4, down: true };
        let click = ToNet::Button {
            button: MouseButton::Left,
            down: true,
        };
        let wheel = ToNet::Wheel { dx: 0, dy: 120 };
        let moved = ToNet::Move { x: 1, y: 2 };
        // (recovering, input held) → dropped: input, pointer.
        for (recovering, held, input, pointer) in [
            (false, false, false, false),
            (false, true, true, false),
            (true, true, true, true),
        ] {
            for m in [&key, &click, &wheel] {
                assert_eq!(held_back(m, recovering, held), input);
            }
            assert_eq!(held_back(&moved, recovering, held), pointer);
            for m in [ToNet::ReleaseAll, ToNet::Hangup] {
                assert!(!held_back(&m, recovering, held));
            }
        }
    }
}
