//! One remote-control session (stage 1 LAN development mode).
//!
//! Threads: the network task runs on Tauri's tokio runtime; decoding and
//! presenting run on a dedicated render thread; the video window and its
//! input handling live on the main (UI) thread.

use crate::commands::{Failure, Reason, internal};
use crate::video;
use rapport_input::MouseButton;
use rapport_protocol::Channel;
use rapport_protocol::v1::{ErrorCode, NoticeKind, Permission, QualityMode};
use rapport_session::dev_lan;
use rapport_session::{ControllerEvent, ControllerSession};
use rapport_transport::{Event, Peer, Role, TransportConfig, sdp_fingerprint};
use serde::Serialize;
use std::collections::HashSet;
use std::net::SocketAddr;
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

/// UI event: `true` while the agent shows the secure desktop (UAC prompt,
/// lock screen), which it cannot capture or control; `false` when video
/// resumes.
pub const SECURE_DESKTOP_EVENT: &str = "secure-desktop";

/// Network task -> render thread.
pub enum ToRender {
    Video(Vec<u8>),
    StreamHint(u32, u32),
    Rtt(Option<Duration>),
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
    pub width: u32,
    pub height: u32,
    pub fps: f64,
    pub rtt_ms: Option<u64>,
    pub hardware_decode: bool,
}

/// Handle kept in the application state while a session runs.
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

fn parse_target(host: &str) -> (String, u16) {
    match host.parse::<SocketAddr>() {
        Ok(a) => (a.ip().to_string(), a.port()),
        Err(_) => (host.to_owned(), dev_lan::DEFAULT_PORT),
    }
}

pub async fn start(
    app: AppHandle,
    host: &str,
    code: &str,
    view_only: bool,
) -> Result<Active, Failure> {
    let (peer, events) = Peer::new(TransportConfig::new(Role::Controller))
        .await
        .map_err(internal)?;
    let peer = Arc::new(peer);
    peer.create_offer().await.map_err(internal)?;
    let offer = peer
        .local_sdp_after_gathering(Duration::from_secs(10))
        .await
        .map_err(internal)?;

    let (target, port) = parse_target(host);
    let code = code.to_owned();
    tracing::info!("pairing with {target}:{port}");
    let answer = tokio::task::spawn_blocking(move || {
        dev_lan::controller_pair((target.as_str(), port), &code, &offer)
    })
    .await
    .map_err(internal)?
    .map_err(pairing_failure)?;
    peer.accept_answer(&answer).await.map_err(internal)?;
    let expected_fp = sdp_fingerprint(&answer).map_err(|e| Failure::with(Reason::Security, e))?;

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
            let _ = tx.send(video::create(parent, net, view_only, size).map_err(internal));
        })
        .map_err(internal)?;
    }
    let hwnd = rx.await.map_err(internal)??;

    let (render_tx, render_rx) = std::sync::mpsc::channel();
    let renderer = {
        let (app, net, size) = (app.clone(), net_tx.clone(), size.clone());
        std::thread::Builder::new()
            .name("rapport-render".into())
            .spawn(move || video::render_loop(hwnd, render_rx, net, size, app))
    };
    let renderer = match renderer {
        Ok(r) => r,
        Err(e) => {
            let _ = app.run_on_main_thread(video::destroy);
            return Err(internal(e));
        }
    };

    let (done_tx, done_rx) = oneshot::channel();
    tauri::async_runtime::spawn(async move {
        let failure = net_loop(&peer, events, net_rx, &render_tx, &app, expected_fp).await;
        let _ = peer.close().await;
        // Stop the renderer before its window disappears.
        drop(render_tx);
        let _ = tokio::task::spawn_blocking(move || renderer.join()).await;
        let _ = app.run_on_main_thread(video::destroy);
        if let Some(f) = failure {
            tracing::info!("session ended: {:?} {:?}", f.reason, f.detail);
            if let Some(state) = app.try_state::<crate::commands::Client>()
                && let Ok(mut a) = state.active.lock()
            {
                *a = None;
            }
            let _ = app.emit("session-ended", f);
        } else {
            tracing::info!("session ended locally");
        }
        let _ = done_tx.send(());
    });

    Ok(Active {
        net: net_tx,
        done: done_rx,
    })
}

/// Runs until the session ends; `None` means we hung up ourselves.
async fn net_loop(
    peer: &Peer,
    mut events: mpsc::Receiver<Event>,
    mut from_ui: mpsc::UnboundedReceiver<ToNet>,
    to_render: &std::sync::mpsc::Sender<ToRender>,
    app: &AppHandle,
    expected_fp: [u8; 32],
) -> Option<Failure> {
    let mut session =
        ControllerSession::new(Instant::now(), vec![Permission::View, Permission::Input], 0);
    let mut active_display = 1u32;
    // The agent shows the secure desktop (UAC, lock screen) and sends no
    // video; the UI shows a banner until video resumes.
    let mut secure_desktop = false;
    let mut sent_shapes: HashSet<u32> = HashSet::new();
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let mut last_rtt = Instant::now();
    loop {
        tokio::select! {
            ev = events.recv() => {
                let Some(ev) = ev else { return Some(Failure::new(Reason::ConnectionLost)) };
                match ev {
                    Event::Connected => {
                        if let Err(e) = peer.verify_remote_fingerprint(&expected_fp).await {
                            return Some(Failure::with(Reason::Security, e));
                        }
                        tracing::info!("connected (DTLS fingerprint verified)");
                    }
                    Event::ChannelOpen(Channel::Control) => {
                        let o = session.hello(Instant::now());
                        let _ = peer.send(o.channel, &o.data).await;
                    }
                    Event::Data { channel: Channel::Control, data } => {
                        let Ok(evs) = session.on_control(Instant::now(), &data) else { continue };
                        for e in evs {
                            match e {
                                ControllerEvent::Send(o) => {
                                    let _ = peer.send(o.channel, &o.data).await;
                                }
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
                                            let _ = app.emit(SECURE_DESKTOP_EVENT, true);
                                        }
                                    } else {
                                        tracing::info!("notice from agent: {name}");
                                    }
                                }
                                ControllerEvent::Hangup { reason } => {
                                    let name = ErrorCode::try_from(reason).map_or("unknown".into(), |c| c.as_str_name().to_owned());
                                    return Some(Failure::with(Reason::Hangup, name));
                                }
                                ControllerEvent::SessionLost => return Some(Failure::new(Reason::SessionLost)),
                                _ => {}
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
                                let _ = app.run_on_main_thread(move || video::add_cursor(&shape));
                            }
                            let _ = app.run_on_main_thread(move || video::set_cursor(shape_id, visible));
                        }
                    }
                    Event::VideoFrame { data, .. } => {
                        if secure_desktop {
                            // Video only flows again once the agent can
                            // capture; a stray late frame hides the banner
                            // until the next notice at most 2 s later.
                            tracing::info!("video resumed after the secure desktop");
                            secure_desktop = false;
                            let _ = app.emit(SECURE_DESKTOP_EVENT, false);
                        }
                        let _ = to_render.send(ToRender::Video(data));
                    }
                    Event::VideoLoss => {
                        // The transport already asked for a keyframe and holds
                        // frames back until it arrives.
                        tracing::debug!("video packets lost; waiting for a keyframe");
                    }
                    Event::Disconnected | Event::Failed | Event::Closed => {
                        return Some(Failure::with(Reason::ConnectionLost, format!("{ev:?}")));
                    }
                    _ => {}
                }
            }
            msg = from_ui.recv() => {
                // All senders gone: the client is shutting down.
                let msg = msg?;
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
            _ = tick.tick() => {
                for e in session.tick(Instant::now()) {
                    match e {
                        ControllerEvent::Send(o) => {
                            let _ = peer.send(o.channel, &o.data).await;
                        }
                        ControllerEvent::SessionLost => return Some(Failure::new(Reason::SessionLost)),
                        _ => {}
                    }
                }
                if last_rtt.elapsed() >= Duration::from_secs(1) {
                    last_rtt = Instant::now();
                    let _ = to_render.send(ToRender::Rtt(session.rtt()));
                }
            }
        }
    }
}

/// Pairing errors the user can act on get their own reason (and no English
/// detail); anything else stays a generic pairing failure with the detail.
fn pairing_failure(e: std::io::Error) -> Failure {
    use std::io::ErrorKind as K;
    match e.kind() {
        K::PermissionDenied => Failure::new(Reason::WrongPairingCode),
        K::ConnectionRefused
        | K::TimedOut
        | K::HostUnreachable
        | K::NetworkUnreachable
        | K::AddrNotAvailable => Failure::new(Reason::AgentUnreachable),
        _ => Failure::with(Reason::PairingFailed, e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_errors_get_actionable_reasons() {
        use std::io::{Error, ErrorKind};
        let r = |k| pairing_failure(Error::new(k, "x"));
        let wrong = r(ErrorKind::PermissionDenied);
        assert_eq!(wrong.reason, Reason::WrongPairingCode);
        assert!(wrong.detail.is_none());
        for k in [ErrorKind::ConnectionRefused, ErrorKind::TimedOut] {
            assert_eq!(r(k).reason, Reason::AgentUnreachable);
        }
        let other = pairing_failure(Error::other("malformed reply"));
        assert_eq!(other.reason, Reason::PairingFailed);
        assert_eq!(other.detail.as_deref(), Some("malformed reply"));
    }

    #[test]
    fn target_defaults_to_the_dev_lan_port() {
        assert_eq!(
            parse_target("192.168.1.23"),
            ("192.168.1.23".into(), dev_lan::DEFAULT_PORT)
        );
        assert_eq!(parse_target("10.0.0.5:5000"), ("10.0.0.5".into(), 5000));
        assert_eq!(parse_target("[::1]:47601"), ("::1".into(), 47601));
        assert_eq!(
            parse_target("agent.lan"),
            ("agent.lan".into(), dev_lan::DEFAULT_PORT)
        );
    }

    #[test]
    fn video_size_round_trips_and_has_a_default() {
        let s = VideoSize::default();
        assert_eq!(s.get(), (1920, 1080));
        s.set((3840, 2160));
        assert_eq!(s.get(), (3840, 2160));
    }
}
