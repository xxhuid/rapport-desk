//! Agent (controlled side) session state machine.
//!
//! Rules from `docs/protocol.md`:
//! * §8.1 nothing is streamed and no input is processed before the
//!   controller's `SessionHello`;
//! * §8.2 permissions are checked per message; denied input is dropped with
//!   a `Notice`, the session stays up;
//! * §8.3 every key and button is released when messages stop, the
//!   peer hangs up, or input permission is revoked.

use crate::cursor::ShapeSender;
use crate::liveness::{Cause, Silence, Watch};
use crate::recovery::{AGENT_RECOVERY_LIMIT, CONTROL_STALL_LIMIT, Liveness};
use crate::{FEATURE_INPUT_RESYNC, Outgoing, Pinger, RELEASE_TIMEOUT, SessionError, decode};
use rapport_input::{LockState, MouseButton, MouseEvent};
use rapport_protocol::Channel;
use rapport_protocol::v1::{
    ControlMessage, CursorMessage, CursorPosition, DisplayInfo, Hangup, InputMessage, Notice,
    NoticeKind, NoticeLevel, Permission, PermissionsUpdate, Pong, QualitySettings, SessionHelloAck,
    TrustOutcome, TrustResult, control_message, cursor_message, input_message,
};
use std::time::{Duration, Instant};

/// Something the agent application must do.
#[derive(Debug, Clone, PartialEq)]
pub enum AgentAction {
    Send(Outgoing),
    Inject(InputCommand),
    /// Release every key and button injected so far.
    ReleaseAll,
    /// Handshake done: start capturing and streaming this display.
    Started {
        display_id: u32,
    },
    SelectDisplay(u32),
    Quality(QualitySettings),
    /// The path broke: stop streaming and wait for the controller's ICE
    /// restart (design §5.3, §13.3).
    Interrupted(Cause),
    /// The controller is heard again, or ICE reconnected after a restart:
    /// force a keyframe and stream again.
    Resumed,
    /// Not recovered within
    /// [`AGENT_RECOVERY_LIMIT`](crate::recovery::AGENT_RECOVERY_LIMIT), or
    /// again and again without any message: the session is over.
    SessionLost,
    /// The controller ended the session (authoritative: it came over DTLS).
    Hangup {
        reason: i32,
    },
    /// The controller asks to become a trusted device
    /// (`docs/stage2-trusted-devices-design.md` §3.3). The application
    /// checks the rest and answers with [`AgentSession::trust_answer`].
    /// `name` is as received: clean it before showing or storing it.
    TrustRequest {
        name: String,
    },
    /// The controller asks to be removed from the controller list (§3.5);
    /// answer with [`AgentSession::trust_answer`].
    TrustRemoveSelf,
}

/// Trust requests one session may make (design §3.3 rule 3).
pub const MAX_TRUST_REQUESTS: u8 = 3;

/// What this agent supports, in `SessionHelloAck.features`.
pub const AGENT_FEATURES: [&str; 2] = ["auth.device", "trust.request"];

/// One input operation, already validated and permission-checked.
#[derive(Debug, Clone, PartialEq)]
pub enum InputCommand {
    Key { hid_usage: u32, down: bool },
    Text(String),
    Mouse(MouseEvent),
    SyncLocks(LockState),
}

const NOTICE_INTERVAL: Duration = Duration::from_secs(1);
/// How often the secure-desktop notice is repeated while it lasts. The
/// controller hides its banner once video resumes, so a repeat also
/// restores a banner that a late frame cleared too early.
pub const SECURE_DESKTOP_NOTICE_INTERVAL: Duration = Duration::from_secs(2);

pub struct AgentSession {
    displays: Vec<DisplayInfo>,
    active_display: u32,
    granted: Vec<Permission>,
    started: bool,
    liveness: Liveness,
    watch: Watch,
    /// The last message on `control` or `input`.
    last_message: Instant,
    /// The keys were released because messages stopped.
    released: bool,
    /// Why the current recovery began.
    cause: Option<Cause>,
    pinger: Pinger,
    shapes: ShapeSender,
    last_notice: Option<Instant>,
    last_secure_desktop: Option<Instant>,
    path_timer: crate::path::ReportTimer,
    peer_path: Option<rapport_protocol::v1::PathReport>,
    trust_requests: u8,
    trust_pending: bool,
    input_paused: bool,
    /// ICE was restarted and has not connected since.
    restart_pending: bool,
    /// The controller supports [`FEATURE_INPUT_RESYNC`].
    input_resync: bool,
    /// Input is from before the last ICE restart until a `ReleaseAll`.
    input_stale: bool,
}

impl AgentSession {
    /// `granted` is decided by the agent's local policy, never by the
    /// controller (`docs/protocol.md` §5.3).
    pub fn new(
        now: Instant,
        displays: Vec<DisplayInfo>,
        active_display: u32,
        granted: Vec<Permission>,
    ) -> Self {
        Self {
            displays,
            active_display,
            granted,
            started: false,
            liveness: Liveness::Active,
            watch: Watch::new(now),
            last_message: now,
            released: false,
            cause: None,
            pinger: Pinger::new(now),
            shapes: ShapeSender::default(),
            last_notice: None,
            last_secure_desktop: None,
            path_timer: crate::path::ReportTimer::new(now),
            peer_path: None,
            trust_requests: 0,
            trust_pending: false,
            input_paused: false,
            restart_pending: false,
            input_resync: false,
            input_stale: false,
        }
    }

    /// The display being streamed (the controller may have switched).
    pub fn active_display(&self) -> u32 {
        self.active_display
    }

    pub fn is_started(&self) -> bool {
        self.started
    }

    pub fn has(&self, p: Permission) -> bool {
        self.granted.contains(&p)
    }

    pub fn rtt(&self) -> Option<Duration> {
        self.pinger.rtt
    }

    /// True when our next `PathReport` is due (once the session started).
    pub fn path_report_due(&mut self, now: Instant) -> bool {
        self.started && self.liveness == Liveness::Active && self.path_timer.due(now)
    }

    pub fn path_report(&self, r: rapport_protocol::v1::PathReport) -> Outgoing {
        crate::path::report_message(r)
    }

    /// The controller's latest path report, already checked.
    pub fn peer_path(&self) -> Option<&rapport_protocol::v1::PathReport> {
        self.peer_path.as_ref()
    }

    /// Handles a message from the `control` channel.
    pub fn on_control(
        &mut self,
        now: Instant,
        bytes: &[u8],
    ) -> Result<Vec<AgentAction>, SessionError> {
        let msg: ControlMessage = decode(bytes)?;
        self.watch.on_control(now);
        self.watch.heard();
        self.on_message(now);
        let mut out = Vec::new();
        if self.started && matches!(self.liveness, Liveness::Recovering(_)) {
            self.liveness = Liveness::Active;
            out.push(AgentAction::Resumed);
        }
        use control_message::Body;
        match msg.body {
            Some(Body::SessionHello(hello)) if !self.started => {
                self.started = true;
                self.input_resync = hello.features.iter().any(|f| f == FEATURE_INPUT_RESYNC);
                let preferred = hello.preferred_display_id;
                if self.displays.iter().any(|d| d.display_id == preferred) {
                    self.active_display = preferred;
                }
                let ack = SessionHelloAck {
                    features: AGENT_FEATURES.iter().map(|f| (*f).to_owned()).collect(),
                    granted_permissions: self.granted.iter().map(|p| *p as i32).collect(),
                    displays: self.displays.clone(),
                    active_display_id: self.active_display,
                    restore_token: Vec::new(),
                    restore_token_ttl_after_disconnect_s: 0,
                };
                out.push(control(Body::SessionHelloAck(ack)));
                out.push(AgentAction::Started {
                    display_id: self.active_display,
                });
            }
            Some(Body::Ping(p)) => out.push(control(Body::Pong(Pong {
                seq: p.seq,
                echo_sent_at_ms: p.sent_at_ms,
            }))),
            Some(Body::Pong(p)) => {
                if self.pinger.on_pong(now, &p) {
                    self.watch.on_pong(now);
                }
            }
            Some(Body::SelectDisplay(s)) if self.started => {
                if self.displays.iter().any(|d| d.display_id == s.display_id) {
                    self.active_display = s.display_id;
                    out.push(AgentAction::SelectDisplay(s.display_id));
                }
            }
            Some(Body::Quality(q)) if self.started => out.push(AgentAction::Quality(q)),
            Some(Body::PathReport(r)) if self.started => {
                if let Some(r) = crate::path::check_path_report(r) {
                    self.peer_path = Some(r);
                }
            }
            Some(Body::Hangup(h)) => {
                out.push(AgentAction::ReleaseAll);
                out.push(AgentAction::Hangup { reason: h.reason });
            }
            Some(Body::TrustRequest(r)) if self.started => {
                if self.trust_pending || self.trust_requests >= MAX_TRUST_REQUESTS {
                    out.push(trust_result(TrustOutcome::TrustNotAllowed));
                } else {
                    self.trust_requests += 1;
                    self.trust_pending = true;
                    out.push(AgentAction::TrustRequest { name: r.name });
                }
            }
            Some(Body::TrustRemoveSelf(_)) if self.started => {
                if self.trust_pending {
                    out.push(trust_result(TrustOutcome::TrustNotAllowed));
                } else {
                    self.trust_pending = true;
                    out.push(AgentAction::TrustRemoveSelf);
                }
            }
            // Unknown or not-yet-allowed messages are ignored (§3.4).
            _ => {}
        }
        Ok(out)
    }

    /// Handles a message from the `input` channel.
    pub fn on_input(
        &mut self,
        now: Instant,
        bytes: &[u8],
    ) -> Result<Vec<AgentAction>, SessionError> {
        if !self.started {
            return Err(SessionError::NotStarted);
        }
        let msg: InputMessage = decode(bytes)?;
        self.on_message(now);
        // Keys and clicks that were on their way when the path broke must
        // not act seconds later (design §12.13).
        if self.input_stale {
            if !matches!(msg.body, Some(input_message::Body::ReleaseAll(_))) {
                return Ok(Vec::new());
            }
            self.input_stale = false;
        }
        // Nothing is injected until the session is back (design §8 item 2),
        // nor while the local user is asked to trust this controller
        // (trusted-devices design §3.3): it must not click "Allow" itself.
        if self.liveness != Liveness::Active || self.input_paused {
            return Ok(Vec::new());
        }
        if !self.has(Permission::Input) {
            return Ok(self.deny(now).into_iter().collect());
        }
        use input_message::Body;
        let cmd = match msg.body {
            Some(Body::Key(k)) => {
                let mut v = Vec::new();
                if let Some(l) = k.lock_state {
                    v.push(AgentAction::Inject(InputCommand::SyncLocks(LockState {
                        caps: l.caps,
                        num: l.num,
                        scroll: l.scroll,
                    })));
                }
                v.push(AgentAction::Inject(InputCommand::Key {
                    hid_usage: k.hid_usage,
                    down: k.down,
                }));
                return Ok(v);
            }
            Some(Body::Text(t)) => InputCommand::Text(t.text),
            Some(Body::MouseMove(m)) => InputCommand::Mouse(MouseEvent::MoveAbsolute {
                display_id: m.display_id,
                x: m.x,
                y: m.y,
            }),
            Some(Body::MouseMoveRelative(m)) => {
                InputCommand::Mouse(MouseEvent::MoveRelative { dx: m.dx, dy: m.dy })
            }
            Some(Body::MouseButton(b)) => {
                let Some(button) = button(b.button) else {
                    return Ok(Vec::new());
                };
                InputCommand::Mouse(MouseEvent::Button {
                    button,
                    down: b.down,
                })
            }
            Some(Body::MouseWheel(w)) => InputCommand::Mouse(MouseEvent::Wheel {
                delta_x: w.delta_x,
                delta_y: w.delta_y,
            }),
            Some(Body::ReleaseAll(_)) => return Ok(vec![AgentAction::ReleaseAll]),
            None => return Ok(Vec::new()),
        };
        Ok(vec![AgentAction::Inject(cmd)])
    }

    /// Call periodically (e.g. every 100 ms).
    pub fn tick(&mut self, now: Instant) -> Vec<AgentAction> {
        let mut out = Vec::new();
        if !self.started || self.liveness == Liveness::Lost {
            return out;
        }
        // Pings go on while recovering: the first answer ends the recovery.
        if let Some(p) = self.pinger.due(now) {
            out.push(control(control_message::Body::Ping(p)));
        }
        match self.liveness {
            Liveness::Active => {
                if let Some(cause) = self.watch.agent_break(now) {
                    out.extend(self.interrupt(now, cause));
                } else if !self.released
                    && now.saturating_duration_since(self.last_message) >= RELEASE_TIMEOUT
                {
                    // Perhaps only packet loss, so the picture goes on; but
                    // a key held down must not repeat for seconds.
                    self.released = true;
                    out.push(AgentAction::ReleaseAll);
                }
            }
            Liveness::Recovering(since)
                if now.saturating_duration_since(since) >= AGENT_RECOVERY_LIMIT =>
            {
                self.liveness = Liveness::Lost;
                out.push(AgentAction::SessionLost);
            }
            _ => {}
        }
        out
    }

    fn on_message(&mut self, now: Instant) {
        self.last_message = self.last_message.max(now);
        self.released = false;
    }

    /// The transport's counters for the path in use (design §13.3); call
    /// before [`tick`](Self::tick).
    pub fn on_traffic(&mut self, now: Instant, bytes: u64, checks: u64) -> Vec<AgentAction> {
        // The path came back by itself. The controller may not have noticed
        // a thing, and `control` may be blocked for some seconds more. After
        // CONTROL_STALL_LIMIT only a message or an ICE restart will do.
        if self.watch.on_traffic(now, bytes, checks)
            && self.is_recovering()
            && self.cause == Some(Cause::NoData)
            && !self.restart_pending
            && self.watch.silence(now).control < CONTROL_STALL_LIMIT
        {
            self.liveness = Liveness::Active;
            return vec![AgentAction::Resumed];
        }
        Vec::new()
    }

    /// How long nothing was heard, for the log.
    pub fn silence(&self, now: Instant) -> Silence {
        self.watch.silence(now)
    }

    /// The connection broke (ICE failed, or the controller's ICE restart
    /// arrived first): start recovering now (design §5.3 steps 1 and 6).
    pub fn interrupt(&mut self, now: Instant, cause: Cause) -> Vec<AgentAction> {
        if !self.started || self.liveness != Liveness::Active {
            return Vec::new();
        }
        self.cause = Some(cause);
        self.released = true;
        if self.watch.interrupted(cause) {
            self.liveness = Liveness::Lost;
            return vec![
                AgentAction::ReleaseAll,
                AgentAction::Interrupted(cause),
                AgentAction::SessionLost,
            ];
        }
        self.liveness = Liveness::Recovering(now);
        vec![AgentAction::ReleaseAll, AgentAction::Interrupted(cause)]
    }

    /// The controller's ICE restart was accepted: the old path is gone.
    pub fn restart_accepted(&mut self) {
        self.restart_pending = true;
        self.input_stale = self.input_resync;
    }

    /// ICE has a path now. After a restart that ends the recovery (design
    /// §12.12): only the controller could have sent it, sealed. `control`
    /// may need some seconds more, which count as no new interruption.
    pub fn reconnected(&mut self, now: Instant) -> Vec<AgentAction> {
        if !std::mem::take(&mut self.restart_pending) {
            return Vec::new();
        }
        self.watch.reconnected(now);
        if !self.is_recovering() {
            return Vec::new();
        }
        self.liveness = Liveness::Active;
        vec![AgentAction::Resumed]
    }

    pub fn is_recovering(&self) -> bool {
        matches!(self.liveness, Liveness::Recovering(_))
    }

    /// The local user changed what the controller may do.
    pub fn set_permissions(&mut self, granted: Vec<Permission>) -> Vec<AgentAction> {
        let had_input = self.has(Permission::Input);
        self.granted = granted;
        let mut out = Vec::new();
        if had_input && !self.has(Permission::Input) {
            out.push(AgentAction::ReleaseAll);
        }
        out.push(control(control_message::Body::Permissions(
            PermissionsUpdate {
                granted: self.granted.iter().map(|p| *p as i32).collect(),
            },
        )));
        out
    }

    /// Answers the pending [`AgentAction::TrustRequest`] or
    /// [`AgentAction::TrustRemoveSelf`]. Nothing is sent when none is
    /// pending.
    pub fn trust_answer(&mut self, outcome: TrustOutcome) -> Vec<AgentAction> {
        if !std::mem::take(&mut self.trust_pending) {
            return Vec::new();
        }
        vec![trust_result(outcome)]
    }

    pub fn trust_pending(&self) -> bool {
        self.trust_pending
    }

    /// Stops (or resumes) injecting remote input; held keys and buttons
    /// are released when it stops.
    pub fn pause_input(&mut self, paused: bool) -> Vec<AgentAction> {
        let was = std::mem::replace(&mut self.input_paused, paused);
        if paused && !was {
            vec![AgentAction::ReleaseAll]
        } else {
            Vec::new()
        }
    }

    pub fn input_paused(&self) -> bool {
        self.input_paused
    }

    /// The local side ends the session.
    pub fn hangup(&mut self, reason: i32) -> Vec<AgentAction> {
        vec![
            AgentAction::ReleaseAll,
            control(control_message::Body::Hangup(Hangup { reason })),
        ]
    }

    /// The cursor shape changed; returns a message only for new shapes.
    pub fn cursor_shape(
        &mut self,
        width: u32,
        height: u32,
        hotspot: (u32, u32),
        rgba: Vec<u8>,
    ) -> Option<Outgoing> {
        self.shapes.update(width, height, hotspot, rgba).map(|s| {
            Outgoing::new(
                Channel::Control,
                &ControlMessage {
                    body: Some(control_message::Body::CursorShape(s)),
                },
            )
        })
    }

    /// Cursor moved: `x`, `y` normalized 0..=65535 on `display_id`.
    pub fn cursor_position(&self, display_id: u32, x: u32, y: u32, visible: bool) -> Outgoing {
        let pos = CursorPosition {
            display_id,
            x,
            y,
            shape_id: self.shapes.current(),
            visible,
        };
        Outgoing::new(
            Channel::Cursor,
            &CursorMessage {
                body: Some(cursor_message::Body::Position(pos)),
            },
        )
    }

    /// The screen cannot be captured because Windows shows the secure
    /// desktop (UAC prompt, lock screen, sign-in). Call it on every failed
    /// capture; returns a notice at most every
    /// `SECURE_DESKTOP_NOTICE_INTERVAL`, and only once the session started.
    pub fn secure_desktop(&mut self, now: Instant) -> Option<Outgoing> {
        if !self.started
            || self
                .last_secure_desktop
                .is_some_and(|t| now.saturating_duration_since(t) < SECURE_DESKTOP_NOTICE_INTERVAL)
        {
            return None;
        }
        self.last_secure_desktop = Some(now);
        Some(Outgoing::new(
            Channel::Control,
            &ControlMessage {
                body: Some(control_message::Body::Notice(Notice {
                    level: NoticeLevel::NoticeWarning as i32,
                    kind: NoticeKind::PeerSecureDesktop as i32,
                    args: Default::default(),
                })),
            },
        ))
    }

    /// Capturing works again: the next secure desktop is announced at once.
    pub fn desktop_available(&mut self) {
        self.last_secure_desktop = None;
    }

    fn deny(&mut self, now: Instant) -> Option<AgentAction> {
        if self
            .last_notice
            .is_some_and(|t| now.saturating_duration_since(t) < NOTICE_INTERVAL)
        {
            return None;
        }
        self.last_notice = Some(now);
        Some(control(control_message::Body::Notice(Notice {
            level: NoticeLevel::NoticeWarning as i32,
            kind: NoticeKind::PermissionDeniedNotice as i32,
            args: Default::default(),
        })))
    }
}

fn trust_result(outcome: TrustOutcome) -> AgentAction {
    control(control_message::Body::TrustResult(TrustResult {
        outcome: outcome as i32,
    }))
}

fn control(body: control_message::Body) -> AgentAction {
    AgentAction::Send(Outgoing::new(
        Channel::Control,
        &ControlMessage { body: Some(body) },
    ))
}

fn button(v: i32) -> Option<MouseButton> {
    use rapport_protocol::v1::MouseButton as P;
    Some(match P::try_from(v).ok()? {
        P::MouseLeft => MouseButton::Left,
        P::MouseRight => MouseButton::Right,
        P::MouseMiddle => MouseButton::Middle,
        P::MouseBack => MouseButton::Back,
        P::MouseForward => MouseButton::Forward,
        P::Unspecified => return None,
    })
}
