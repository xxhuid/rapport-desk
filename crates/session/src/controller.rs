//! Controller session state machine: handshake, heartbeat, received cursor
//! and notices, and encoding of the user's keyboard and mouse input.

use crate::cursor::ShapeCache;
use crate::liveness::{Cause, Silence, Watch};
use crate::path::{ReportTimer, check_path_report, report_message};
use crate::recovery::{Liveness, RECOVERY_LIMIT};
use crate::{FEATURE_INPUT_RESYNC, Outgoing, Pinger, RELEASE_TIMEOUT, SessionError, decode};
use rapport_protocol::Channel;
use rapport_protocol::v1::{
    ControlMessage, CursorMessage, CursorShape, DisplayInfo, Hangup, InputMessage, KeyEvent,
    LockState, MouseButton as PButton, MouseButtonEvent, MouseMove, MouseWheel, PathReport,
    Permission, Pong, QualityMode, QualitySettings, ReleaseAll, SelectDisplay, SessionHello,
    TextInput, control_message, cursor_message, input_message,
};
use std::time::{Duration, Instant};

/// Something the controller application must react to.
#[derive(Debug, Clone, PartialEq)]
pub enum ControllerEvent {
    Send(Outgoing),
    /// The agent accepted the session.
    Ready {
        displays: Vec<DisplayInfo>,
        active_display: u32,
        granted: Vec<Permission>,
    },
    DisplaysChanged {
        displays: Vec<DisplayInfo>,
        active_display: u32,
    },
    PermissionsChanged(Vec<Permission>),
    /// The cursor moved or changed; draw it locally (lower latency than
    /// waiting for it in the video).
    Cursor {
        display_id: u32,
        x: u32,
        y: u32,
        visible: bool,
        shape_id: u32,
    },
    /// `NoticeKind` value; the UI shows the localized text (§3.5).
    Notice {
        kind: i32,
    },
    /// The agent's latest path report, already checked.
    PeerPath(PathReport),
    /// The path broke: show "reconnecting", stop sending input, restart ICE
    /// (design §5.2, §13.3).
    Interrupted(Cause),
    /// The agent hears us again, or ICE reconnected after a restart: back
    /// to normal.
    Resumed,
    /// Not recovered within [`RECOVERY_LIMIT`](crate::recovery::RECOVERY_LIMIT),
    /// or again and again without any answer.
    SessionLost,
    Hangup {
        reason: i32,
    },
}

pub struct ControllerSession {
    requested: Vec<Permission>,
    preferred_display: u32,
    started: bool,
    liveness: Liveness,
    watch: Watch,
    /// No answer for a while: the user's input is held back.
    input_held: bool,
    pinger: Pinger,
    /// The first ping of the current recovery: only its answer, or a later
    /// one, shows that the agent hears us again (design §12.5).
    fresh_ping: u64,
    /// ICE was restarted and has not connected since.
    restart_pending: bool,
    shapes: ShapeCache,
    path_timer: ReportTimer,
    peer_path: Option<PathReport>,
}

/// Text input is split so every message stays well under the size limit.
const TEXT_CHUNK_CHARS: usize = 4096;

impl ControllerSession {
    pub fn new(now: Instant, requested: Vec<Permission>, preferred_display: u32) -> Self {
        Self {
            requested,
            preferred_display,
            started: false,
            liveness: Liveness::Active,
            watch: Watch::new(now),
            input_held: false,
            fresh_ping: 0,
            restart_pending: false,
            pinger: Pinger::new(now),
            shapes: ShapeCache::default(),
            path_timer: ReportTimer::new(now),
            peer_path: None,
        }
    }

    /// The first message once the `control` channel is open.
    pub fn hello(&mut self, now: Instant) -> Outgoing {
        self.watch.on_control(now);
        let hello = SessionHello {
            features: vec![FEATURE_INPUT_RESYNC.to_owned()],
            path_policy: 0,
            requested_permissions: self.requested.iter().map(|p| *p as i32).collect(),
            preferred_display_id: self.preferred_display,
        };
        control(control_message::Body::SessionHello(hello))
    }

    pub fn rtt(&self) -> Option<Duration> {
        self.pinger.rtt
    }

    /// True when our next `PathReport` is due (every
    /// [`PATH_REPORT_INTERVAL`](crate::path::PATH_REPORT_INTERVAL), once the
    /// session has started).
    pub fn path_report_due(&mut self, now: Instant) -> bool {
        self.started && self.liveness == Liveness::Active && self.path_timer.due(now)
    }

    pub fn path_report(&self, r: PathReport) -> Outgoing {
        report_message(r)
    }

    pub fn peer_path(&self) -> Option<&PathReport> {
        self.peer_path.as_ref()
    }

    pub fn cursor_shape(&self, id: u32) -> Option<&CursorShape> {
        self.shapes.get(id)
    }

    pub fn on_control(
        &mut self,
        now: Instant,
        bytes: &[u8],
    ) -> Result<Vec<ControllerEvent>, SessionError> {
        let msg: ControlMessage = decode(bytes)?;
        self.watch.on_control(now);
        use control_message::Body;
        let mut out = Vec::new();
        match msg.body {
            Some(Body::SessionHelloAck(a)) if !self.started => {
                self.started = true;
                self.watch.on_pong(now);
                out.push(ControllerEvent::Ready {
                    displays: a.displays,
                    active_display: a.active_display_id,
                    granted: permissions(&a.granted_permissions),
                });
            }
            Some(Body::Ping(p)) => out.push(ControllerEvent::Send(control(Body::Pong(Pong {
                seq: p.seq,
                echo_sent_at_ms: p.sent_at_ms,
            })))),
            Some(Body::Pong(p)) => {
                if self.pinger.on_pong(now, &p) {
                    self.watch.on_pong(now);
                    self.watch.heard();
                    self.input_held = false;
                    // Other messages, and answers to older pings, only show
                    // that we hear the agent.
                    if p.seq >= self.fresh_ping {
                        out.extend(self.resume());
                    }
                }
            }
            Some(Body::DisplayList(d)) => out.push(ControllerEvent::DisplaysChanged {
                displays: d.displays,
                active_display: d.active_display_id,
            }),
            Some(Body::CursorShape(s)) => {
                self.shapes.insert(s);
            }
            Some(Body::Permissions(p)) => {
                out.push(ControllerEvent::PermissionsChanged(permissions(&p.granted)))
            }
            Some(Body::Notice(n)) => out.push(ControllerEvent::Notice { kind: n.kind }),
            Some(Body::PathReport(r)) if self.started => {
                if let Some(r) = check_path_report(r) {
                    self.peer_path = Some(r.clone());
                    out.push(ControllerEvent::PeerPath(r));
                }
            }
            Some(Body::Hangup(h)) => out.push(ControllerEvent::Hangup { reason: h.reason }),
            _ => {}
        }
        Ok(out)
    }

    pub fn on_cursor(&mut self, bytes: &[u8]) -> Result<Option<ControllerEvent>, SessionError> {
        let msg: CursorMessage = decode(bytes)?;
        Ok(msg.body.map(
            |cursor_message::Body::Position(p)| ControllerEvent::Cursor {
                display_id: p.display_id,
                x: p.x,
                y: p.y,
                visible: p.visible,
                shape_id: p.shape_id,
            },
        ))
    }

    pub fn tick(&mut self, now: Instant) -> Vec<ControllerEvent> {
        let mut out = Vec::new();
        if !self.started || self.liveness == Liveness::Lost {
            return out;
        }
        // Pings go on while recovering: the first answer ends the recovery.
        if let Some(p) = self.pinger.due(now) {
            out.push(ControllerEvent::Send(control(control_message::Body::Ping(
                p,
            ))));
        }
        match self.liveness {
            Liveness::Active => {
                if let Some(cause) = self.watch.controller_break(now) {
                    out.extend(self.interrupt(now, cause));
                } else if !self.input_held && self.watch.silence(now).pong >= RELEASE_TIMEOUT {
                    // The agent has released the keys, or will: what is
                    // typed now would arrive late and without its Shift.
                    self.input_held = true;
                    out.push(ControllerEvent::Send(self.release_all()));
                }
            }
            Liveness::Recovering(since)
                if now.saturating_duration_since(since) >= RECOVERY_LIMIT =>
            {
                self.liveness = Liveness::Lost;
                out.push(ControllerEvent::SessionLost);
            }
            _ => {}
        }
        out
    }

    /// The transport's counters for the path in use (design §13.3); call
    /// before [`tick`](Self::tick).
    pub fn on_traffic(&mut self, now: Instant, bytes: u64, checks: u64) {
        self.watch.on_traffic(now, bytes, checks);
    }

    /// How long nothing was heard, for the log.
    pub fn silence(&self, now: Instant) -> Silence {
        self.watch.silence(now)
    }

    /// The connection broke (ICE failed): start recovering now instead of
    /// waiting for silence (design §5.1).
    pub fn interrupt(&mut self, now: Instant, cause: Cause) -> Vec<ControllerEvent> {
        if !self.started || self.liveness != Liveness::Active {
            return Vec::new();
        }
        if self.watch.interrupted(cause) {
            self.liveness = Liveness::Lost;
            return vec![
                ControllerEvent::Interrupted(cause),
                ControllerEvent::SessionLost,
            ];
        }
        self.liveness = Liveness::Recovering(now);
        self.fresh_ping = self.pinger.hurry(now);
        vec![ControllerEvent::Interrupted(cause)]
    }

    /// An ICE restart was started: the old path is gone.
    pub fn restart_sent(&mut self) {
        self.restart_pending = true;
    }

    /// ICE has a path now. After a restart that ends the recovery (design
    /// §12.12): only the agent could have answered it, sealed. `control`
    /// may need some seconds more, which count as no new interruption.
    pub fn reconnected(&mut self, now: Instant) -> Vec<ControllerEvent> {
        if !std::mem::take(&mut self.restart_pending) {
            return Vec::new();
        }
        self.watch.reconnected(now);
        self.resume()
    }

    fn resume(&mut self) -> Vec<ControllerEvent> {
        if !matches!(self.liveness, Liveness::Recovering(_)) {
            return Vec::new();
        }
        self.liveness = Liveness::Active;
        self.input_held = false;
        // Keys let go meanwhile were not sent. After an ICE restart this
        // also tells the agent that what it got on `input` before is from
        // before the break (design §12.13).
        vec![
            ControllerEvent::Resumed,
            ControllerEvent::Send(self.release_all()),
        ]
    }

    /// Keys, clicks and the wheel must not be sent now: they would act late,
    /// or without the modifier keys held with them (design §13.12).
    pub fn input_held(&self) -> bool {
        self.input_held || self.liveness != Liveness::Active
    }

    /// When the current recovery began.
    pub fn recovering_since(&self) -> Option<Instant> {
        match self.liveness {
            Liveness::Recovering(t) => Some(t),
            _ => None,
        }
    }

    pub fn select_display(&self, display_id: u32) -> Outgoing {
        control(control_message::Body::SelectDisplay(SelectDisplay {
            display_id,
        }))
    }

    /// Picture quality mode (`docs/milestones.md` 1.6); no frame-rate or
    /// bitrate limit of the controller's own.
    pub fn quality(&self, mode: QualityMode) -> Outgoing {
        control(control_message::Body::Quality(QualitySettings {
            mode: mode as i32,
            max_fps: 0,
            max_bitrate_kbps: 0,
        }))
    }

    pub fn hangup(&self, reason: i32) -> Outgoing {
        control(control_message::Body::Hangup(Hangup { reason }))
    }

    // ---- input (`input` channel) ----

    pub fn key(
        &self,
        hid_usage: u32,
        down: bool,
        locks: Option<rapport_input::LockState>,
    ) -> Outgoing {
        input(input_message::Body::Key(KeyEvent {
            hid_usage,
            down,
            lock_state: locks.map(|l| LockState {
                caps: l.caps,
                num: l.num,
                scroll: l.scroll,
            }),
        }))
    }

    /// Text input mode; long text is split into several messages.
    pub fn text(&self, text: &str) -> Vec<Outgoing> {
        let chars: Vec<char> = text.chars().collect();
        chars
            .chunks(TEXT_CHUNK_CHARS)
            .map(|c| {
                input(input_message::Body::Text(TextInput {
                    text: c.iter().collect(),
                }))
            })
            .collect()
    }

    pub fn mouse_move(&self, display_id: u32, x: u32, y: u32) -> Outgoing {
        input(input_message::Body::MouseMove(MouseMove {
            display_id,
            x,
            y,
        }))
    }

    pub fn mouse_button(&self, button: rapport_input::MouseButton, down: bool) -> Outgoing {
        use rapport_input::MouseButton as B;
        let b = match button {
            B::Left => PButton::MouseLeft,
            B::Right => PButton::MouseRight,
            B::Middle => PButton::MouseMiddle,
            B::Back => PButton::MouseBack,
            B::Forward => PButton::MouseForward,
        };
        input(input_message::Body::MouseButton(MouseButtonEvent {
            button: b as i32,
            down,
        }))
    }

    pub fn wheel(&self, delta_x: i32, delta_y: i32) -> Outgoing {
        input(input_message::Body::MouseWheel(MouseWheel {
            delta_x,
            delta_y,
        }))
    }

    /// Send when the controller window loses focus (§8.3).
    pub fn release_all(&self) -> Outgoing {
        input(input_message::Body::ReleaseAll(ReleaseAll {}))
    }
}

fn control(body: control_message::Body) -> Outgoing {
    Outgoing::new(Channel::Control, &ControlMessage { body: Some(body) })
}

fn input(body: input_message::Body) -> Outgoing {
    Outgoing::new(Channel::Input, &InputMessage { body: Some(body) })
}

fn permissions(v: &[i32]) -> Vec<Permission> {
    v.iter()
        .filter_map(|p| Permission::try_from(*p).ok())
        .filter(|p| *p != Permission::Unspecified)
        .collect()
}
