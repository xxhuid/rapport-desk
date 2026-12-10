//! A remote-control session once its connection is up
//! (`docs/stage2-client-design.md` §9): video window, rendering, input and
//! the session protocol. How the connection was made (`dev_lan` pairing,
//! later the signaling flow) ends at [`run`].
//!
//! Every session has its own network task (on Tauri's tokio runtime), its
//! own render thread with its own decoder, and its own video window on the
//! main (UI) thread. Nothing here assumes there is only one session.

use crate::commands::{Client, Failure, Reason, internal, session_hex};
use crate::video;
use rapport_crypto::SessionId;
use rapport_input::MouseButton;
use rapport_protocol::Channel;
use rapport_protocol::v1::{ErrorCode, NoticeKind, Permission, QualityMode};
use rapport_session::{ControllerEvent, ControllerSession};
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
pub struct Ended {
    pub session: String,
    pub failure: Failure,
}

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
    pub session: String,
    pub width: u32,
    pub height: u32,
    pub fps: f64,
    pub rtt_ms: Option<u64>,
    pub hardware_decode: bool,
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
/// network task. `expected_fp` is the agent's DTLS fingerprint from its
/// authenticated answer; the connection is dropped if the peer's
/// certificate does not match it.
pub async fn run(
    app: AppHandle,
    session: SessionId,
    peer: Arc<Peer>,
    events: mpsc::Receiver<Event>,
    expected_fp: [u8; 32],
    view_only: bool,
) -> Result<(), Failure> {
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
        let failure = net_loop(&ctx, events, net_rx, expected_fp).await;
        let _ = peer.close().await;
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

/// What the network task needs besides its channels.
struct Ctx<'a> {
    app: &'a AppHandle,
    session: SessionId,
    peer: &'a Peer,
    to_render: &'a std::sync::mpsc::Sender<ToRender>,
}

impl Ctx<'_> {
    fn secure_desktop(&self, active: bool) {
        let _ = self.app.emit(
            SECURE_DESKTOP_EVENT,
            SecureDesktop {
                session: session_hex(&self.session),
                active,
            },
        );
    }
}

/// Runs until the session ends; `None` means we hung up ourselves.
async fn net_loop(
    ctx: &Ctx<'_>,
    mut events: mpsc::Receiver<Event>,
    mut from_ui: mpsc::UnboundedReceiver<ToNet>,
    expected_fp: [u8; 32],
) -> Option<Failure> {
    let (peer, to_render, session_id) = (ctx.peer, ctx.to_render, ctx.session);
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
                                            ctx.secure_desktop(true);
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
}
