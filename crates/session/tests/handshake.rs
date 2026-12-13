//! Controller and agent sessions wired back-to-back in memory.

use rapport_input::{MouseButton, MouseEvent};
use rapport_protocol::Channel;
use rapport_protocol::v1::{DisplayInfo, NoticeKind, Permission, QualityMode, QualitySettings};
use rapport_session::agent::InputCommand;
use rapport_session::{
    AgentAction, AgentSession, ControllerEvent, ControllerSession, HEARTBEAT_TIMEOUT, Outgoing,
    SessionError,
};
use std::time::{Duration, Instant};

fn display(id: u32) -> DisplayInfo {
    DisplayInfo {
        display_id: id,
        name: format!("D{id}"),
        x: 0,
        y: 0,
        width: 1920,
        height: 1080,
        scale_percent: 100,
        primary: id == 1,
    }
}

fn agent(now: Instant, granted: Vec<Permission>) -> AgentSession {
    AgentSession::new(now, vec![display(1), display(2)], 1, granted)
}

/// Delivers an agent's outgoing control message to the controller.
fn to_controller(
    c: &mut ControllerSession,
    now: Instant,
    actions: &[AgentAction],
) -> Vec<ControllerEvent> {
    let mut ev = Vec::new();
    for a in actions {
        if let AgentAction::Send(Outgoing { channel, data }) = a {
            match channel {
                Channel::Control => {
                    ev.extend(c.on_control(now, data).expect("valid control message"))
                }
                Channel::Cursor => ev.extend(c.on_cursor(data).expect("valid cursor message")),
                _ => panic!("unexpected channel {channel:?}"),
            }
        }
    }
    ev
}

fn handshake(
    now: Instant,
    granted: Vec<Permission>,
) -> (ControllerSession, AgentSession, Vec<ControllerEvent>) {
    let mut c = ControllerSession::new(now, vec![Permission::View, Permission::Input], 2);
    let mut a = agent(now, granted);
    let hello = c.hello(now);
    assert_eq!(hello.channel, Channel::Control);
    let acts = a.on_control(now, &hello.data).expect("hello accepted");
    assert!(
        acts.contains(&AgentAction::Started { display_id: 2 }),
        "preferred display honoured: {acts:?}"
    );
    let ev = to_controller(&mut c, now, &acts);
    (c, a, ev)
}

#[test]
fn handshake_reports_displays_and_permissions() {
    let t0 = Instant::now();
    let (_, a, ev) = handshake(t0, vec![Permission::View, Permission::Input]);
    assert!(a.is_started());
    let ControllerEvent::Ready {
        displays,
        active_display,
        granted,
    } = &ev[0]
    else {
        panic!("{ev:?}")
    };
    assert_eq!(displays.len(), 2);
    assert_eq!(*active_display, 2);
    assert_eq!(granted, &vec![Permission::View, Permission::Input]);
}

#[test]
fn input_is_rejected_before_the_handshake() {
    let t0 = Instant::now();
    let c = ControllerSession::new(t0, vec![], 1);
    let mut a = agent(t0, vec![Permission::Input]);
    let key = c.key(0x04, true, None);
    assert_eq!(a.on_input(t0, &key.data), Err(SessionError::NotStarted));
}

#[test]
fn input_becomes_injection_commands() {
    let t0 = Instant::now();
    let (c, mut a, _) = handshake(t0, vec![Permission::View, Permission::Input]);
    let cases = [
        (
            c.key(0x04, true, None),
            InputCommand::Key {
                hid_usage: 0x04,
                down: true,
            },
        ),
        (
            c.mouse_move(1, 100, 200),
            InputCommand::Mouse(MouseEvent::MoveAbsolute {
                display_id: 1,
                x: 100,
                y: 200,
            }),
        ),
        (
            c.mouse_button(MouseButton::Back, true),
            InputCommand::Mouse(MouseEvent::Button {
                button: MouseButton::Back,
                down: true,
            }),
        ),
        (
            c.wheel(0, -120),
            InputCommand::Mouse(MouseEvent::Wheel {
                delta_x: 0,
                delta_y: -120,
            }),
        ),
    ];
    for (msg, want) in cases {
        assert_eq!(msg.channel, Channel::Input);
        assert_eq!(
            a.on_input(t0, &msg.data).unwrap(),
            vec![AgentAction::Inject(want)]
        );
    }
    let text = c.text("你好 🙂");
    assert_eq!(
        a.on_input(t0, &text[0].data).unwrap(),
        vec![AgentAction::Inject(InputCommand::Text("你好 🙂".into()))]
    );
    assert_eq!(
        a.on_input(t0, &c.release_all().data).unwrap(),
        vec![AgentAction::ReleaseAll]
    );
    // Lock state travels with the key and is applied first.
    let locked = c.key(
        0x04,
        true,
        Some(rapport_input::LockState {
            caps: true,
            num: false,
            scroll: false,
        }),
    );
    let acts = a.on_input(t0, &locked.data).unwrap();
    assert!(matches!(acts[0], AgentAction::Inject(InputCommand::SyncLocks(l)) if l.caps));
}

#[test]
fn input_without_permission_is_dropped_with_a_rate_limited_notice() {
    let t0 = Instant::now();
    let (mut c, mut a, _) = handshake(t0, vec![Permission::View]);
    let key = c.key(0x04, true, None);
    let first = a.on_input(t0, &key.data).unwrap();
    let ev = to_controller(&mut c, t0, &first);
    assert_eq!(
        ev,
        vec![ControllerEvent::Notice {
            kind: NoticeKind::PermissionDeniedNotice as i32
        }]
    );
    // A burst of denied input produces only one notice per second.
    assert!(
        a.on_input(t0 + Duration::from_millis(100), &key.data)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        a.on_input(t0 + Duration::from_millis(1100), &key.data)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn secure_desktop_notice_is_repeated_slowly_and_reset_when_capture_resumes() {
    let t0 = Instant::now();
    // Before the handshake there is no session to tell.
    assert!(
        agent(t0, vec![Permission::View])
            .secure_desktop(t0)
            .is_none()
    );

    let (mut c, mut a, _) = handshake(t0, vec![Permission::View]);
    let first = a.secure_desktop(t0).expect("first failure is announced");
    let ev = to_controller(&mut c, t0, &[AgentAction::Send(first)]);
    assert_eq!(
        ev,
        vec![ControllerEvent::Notice {
            kind: NoticeKind::PeerSecureDesktop as i32
        }]
    );
    // Capture is retried every 200 ms; only every 2 s becomes a message.
    assert!(a.secure_desktop(t0 + Duration::from_millis(200)).is_none());
    assert!(a.secure_desktop(t0 + Duration::from_millis(1900)).is_none());
    assert!(a.secure_desktop(t0 + Duration::from_secs(2)).is_some());
    // Back to the normal desktop, then UAC again: announced at once.
    a.desktop_available();
    assert!(a.secure_desktop(t0 + Duration::from_millis(2100)).is_some());
}

fn not_sends(v: &[AgentAction]) -> Vec<&AgentAction> {
    v.iter()
        .filter(|x| !matches!(x, AgentAction::Send(_)))
        .collect()
}

#[test]
fn a_heartbeat_timeout_starts_recovery_and_releases_keys_once() {
    let t0 = Instant::now();
    let (_, mut a, _) = handshake(t0, vec![Permission::Input]);
    assert!(not_sends(&a.tick(t0 + Duration::from_millis(500))).is_empty());
    let dead = a.tick(t0 + HEARTBEAT_TIMEOUT);
    assert_eq!(
        not_sends(&dead),
        vec![&AgentAction::ReleaseAll, &AgentAction::Interrupted]
    );
    assert!(a.is_recovering());
    // Only once; pings go on so the controller can answer.
    let later = a.tick(t0 + HEARTBEAT_TIMEOUT * 2);
    assert!(not_sends(&later).is_empty());
    assert!(later.iter().any(|x| matches!(x, AgentAction::Send(_))));
    // No path reports while recovering.
    assert!(!a.path_report_due(t0 + HEARTBEAT_TIMEOUT * 2));
}

#[test]
fn recovery_ends_with_the_next_control_message() {
    let t0 = Instant::now();
    let (mut c, mut a, _) = handshake(t0, vec![Permission::Input]);
    let t1 = t0 + HEARTBEAT_TIMEOUT;
    assert!(c.tick(t1).contains(&ControllerEvent::Interrupted));
    assert_eq!(c.recovering_since(), Some(t1));
    assert!(not_sends(&a.tick(t1)).contains(&&AgentAction::Interrupted));
    // Input sent meanwhile is not injected.
    let key = c.key(4, true, None);
    assert!(a.on_input(t1, &key.data).unwrap().is_empty());
    // ICE is back: the first control message ends the recovery, both ways.
    let t2 = t1 + Duration::from_secs(5);
    let ping = c
        .tick(t2)
        .into_iter()
        .find_map(|e| match e {
            ControllerEvent::Send(o) => Some(o),
            _ => None,
        })
        .expect("a ping");
    let back = a.on_control(t2, &ping.data).unwrap();
    assert_eq!(back.first(), Some(&AgentAction::Resumed));
    assert!(!a.is_recovering());
    let ev = to_controller(&mut c, t2, &back);
    assert_eq!(ev.first(), Some(&ControllerEvent::Resumed));
    assert_eq!(c.recovering_since(), None);
    // Input works again.
    let key = c.key(4, true, None);
    assert!(!a.on_input(t2, &key.data).unwrap().is_empty());
}

#[test]
fn thirty_seconds_without_recovery_end_the_session() {
    use rapport_session::recovery::RECOVERY_LIMIT;
    let t0 = Instant::now();
    let (mut c, mut a, _) = handshake(t0, vec![Permission::Input]);
    let t1 = t0 + HEARTBEAT_TIMEOUT;
    c.tick(t1);
    a.tick(t1);
    let almost = t1 + RECOVERY_LIMIT - Duration::from_millis(1);
    assert!(!c.tick(almost).contains(&ControllerEvent::SessionLost));
    assert!(!a.tick(almost).contains(&AgentAction::SessionLost));
    assert!(
        c.tick(t1 + RECOVERY_LIMIT)
            .contains(&ControllerEvent::SessionLost)
    );
    assert!(
        a.tick(t1 + RECOVERY_LIMIT)
            .contains(&AgentAction::SessionLost)
    );
    // Then nothing at all.
    assert!(c.tick(t1 + RECOVERY_LIMIT * 2).is_empty());
    assert!(a.tick(t1 + RECOVERY_LIMIT * 2).is_empty());
}

#[test]
fn ice_failure_interrupts_at_once_but_only_an_active_session() {
    let t0 = Instant::now();
    let mut fresh = ControllerSession::new(t0, vec![Permission::View], 1);
    assert!(fresh.interrupt(t0).is_empty(), "not started");
    let (mut c, mut a, _) = handshake(t0, vec![Permission::Input]);
    assert_eq!(c.interrupt(t0), vec![ControllerEvent::Interrupted]);
    assert!(c.interrupt(t0).is_empty(), "already recovering");
    assert_eq!(
        a.interrupt(t0),
        vec![AgentAction::ReleaseAll, AgentAction::Interrupted]
    );
    assert!(a.interrupt(t0).is_empty());
}

#[test]
fn ping_pong_keeps_both_sides_alive_and_measures_rtt() {
    let t0 = Instant::now();
    let (mut c, mut a, _) = handshake(t0, vec![Permission::Input]);
    let mut now = t0;
    for _ in 0..10 {
        now += Duration::from_millis(500);
        // controller -> agent
        for e in c.tick(now) {
            if let ControllerEvent::Send(o) = e {
                let back = a
                    .on_control(now + Duration::from_millis(10), &o.data)
                    .unwrap();
                to_controller(&mut c, now + Duration::from_millis(20), &back);
            }
        }
        // agent -> controller
        let acts = a.tick(now);
        assert!(!acts.contains(&AgentAction::SessionLost));
        for e in to_controller(&mut c, now + Duration::from_millis(5), &acts) {
            if let ControllerEvent::Send(o) = e {
                a.on_control(now + Duration::from_millis(10), &o.data)
                    .unwrap();
            }
        }
    }
    assert_eq!(c.rtt(), Some(Duration::from_millis(20)));
    assert!(a.rtt().is_some());
}

#[test]
fn revoking_input_releases_keys_and_informs_the_controller() {
    let t0 = Instant::now();
    let (mut c, mut a, _) = handshake(t0, vec![Permission::View, Permission::Input]);
    let acts = a.set_permissions(vec![Permission::View]);
    assert_eq!(acts[0], AgentAction::ReleaseAll);
    assert_eq!(
        to_controller(&mut c, t0, &acts),
        vec![ControllerEvent::PermissionsChanged(vec![Permission::View])]
    );
}

#[test]
fn hangup_from_controller_releases_keys() {
    let t0 = Instant::now();
    let (c, mut a, _) = handshake(t0, vec![Permission::Input]);
    let acts = a.on_control(t0, &c.hangup(62).data).unwrap();
    assert_eq!(
        acts,
        vec![AgentAction::ReleaseAll, AgentAction::Hangup { reason: 62 }]
    );
}

#[test]
fn cursor_shapes_are_sent_once_and_cached() {
    let t0 = Instant::now();
    let (mut c, mut a, _) = handshake(t0, vec![Permission::View]);
    let px = vec![9u8; 8 * 8 * 4];
    let shape = a
        .cursor_shape(8, 8, (1, 1), px.clone())
        .expect("first time");
    assert!(
        a.cursor_shape(8, 8, (1, 1), px).is_none(),
        "duplicate suppressed"
    );
    to_controller(&mut c, t0, &[AgentAction::Send(shape)]);
    let pos = a.cursor_position(1, 10, 20, true);
    let ev = to_controller(&mut c, t0, &[AgentAction::Send(pos)]);
    let ControllerEvent::Cursor { shape_id, x, y, .. } = ev[0] else {
        panic!("{ev:?}")
    };
    assert_eq!((x, y), (10, 20));
    assert_eq!(c.cursor_shape(shape_id).map(|s| s.width), Some(8));
}

#[test]
fn select_display_only_accepts_known_displays() {
    let t0 = Instant::now();
    let (c, mut a, _) = handshake(t0, vec![Permission::View]);
    assert_eq!(
        a.on_control(t0, &c.select_display(1).data).unwrap(),
        vec![AgentAction::SelectDisplay(1)]
    );
    assert!(
        a.on_control(t0, &c.select_display(9).data)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn quality_mode_reaches_the_agent() {
    let t0 = Instant::now();
    let (c, mut a, _) = handshake(t0, vec![Permission::View]);
    assert_eq!(
        a.on_control(t0, &c.quality(QualityMode::QualityClarity).data)
            .unwrap(),
        vec![AgentAction::Quality(QualitySettings {
            mode: QualityMode::QualityClarity as i32,
            max_fps: 0,
            max_bitrate_kbps: 0,
        })]
    );
}

#[test]
fn long_text_is_split_below_the_size_limit() {
    let t0 = Instant::now();
    let c = ControllerSession::new(t0, vec![], 1);
    let text: String = std::iter::repeat_n('汉', 10_000).collect();
    let parts = c.text(&text);
    assert_eq!(parts.len(), 3);
    assert!(
        parts
            .iter()
            .all(|p| p.data.len() < rapport_protocol::MAX_MESSAGE_BYTES)
    );
}

#[test]
fn path_reports_flow_both_ways_and_bad_ones_are_dropped() {
    use rapport_protocol::v1::{PathReport, PathType};
    let now = Instant::now();
    let (mut c, mut a, _) = handshake(now, vec![Permission::View]);
    let report = |path: PathType, region: &str| PathReport {
        path: path as i32,
        relay_region: region.into(),
        rtt_ms: 120,
        loss_permille: 3,
        bitrate_kbps: 5000,
    };
    // Due right away, then every interval.
    assert!(a.path_report_due(now));
    assert!(!a.path_report_due(now + Duration::from_secs(1)));
    assert!(c.path_report_due(now));
    let sent = a.path_report(report(PathType::PathRelayTls, "usw"));
    let ev = to_controller(&mut c, now, &[AgentAction::Send(sent)]);
    assert_eq!(
        ev,
        vec![ControllerEvent::PeerPath(report(
            PathType::PathRelayTls,
            "usw"
        ))]
    );
    assert_eq!(
        c.peer_path().map(|r| r.path),
        Some(PathType::PathRelayTls as i32)
    );
    // A bad region is dropped without ending anything; the last good one stays.
    let bad = a.path_report(report(PathType::PathRelayUdp, "US-West"));
    assert!(to_controller(&mut c, now, &[AgentAction::Send(bad)]).is_empty());
    assert_eq!(c.peer_path().map(|r| r.relay_region.as_str()), Some("usw"));
    // The other way.
    let o = c.path_report(report(PathType::PathDirectV4, ""));
    assert!(a.on_control(now, &o.data).unwrap().is_empty());
    assert_eq!(
        a.peer_path().map(|r| r.path),
        Some(PathType::PathDirectV4 as i32)
    );
}

#[test]
fn no_path_report_before_the_session_starts() {
    let now = Instant::now();
    let mut c = ControllerSession::new(now, vec![Permission::View], 1);
    let mut a = agent(now, vec![Permission::View]);
    assert!(!c.path_report_due(now));
    assert!(!a.path_report_due(now));
}

fn control_bytes(body: rapport_protocol::v1::control_message::Body) -> Vec<u8> {
    use prost::Message;
    rapport_protocol::v1::ControlMessage { body: Some(body) }.encode_to_vec()
}

fn trust_request(name: &str) -> Vec<u8> {
    control_bytes(rapport_protocol::v1::control_message::Body::TrustRequest(
        rapport_protocol::v1::TrustRequest { name: name.into() },
    ))
}

fn trust_outcomes(actions: &[AgentAction]) -> Vec<rapport_protocol::v1::TrustOutcome> {
    use prost::Message;
    use rapport_protocol::v1::{ControlMessage, TrustOutcome, control_message::Body};
    actions
        .iter()
        .filter_map(|a| match a {
            AgentAction::Send(Outgoing { data, .. }) => {
                match ControlMessage::decode(data.as_slice()).ok()?.body {
                    Some(Body::TrustResult(r)) => TrustOutcome::try_from(r.outcome).ok(),
                    _ => None,
                }
            }
            _ => None,
        })
        .collect()
}

#[test]
fn hello_ack_advertises_trusted_device_features() {
    let t0 = Instant::now();
    let mut c = ControllerSession::new(t0, vec![Permission::View], 1);
    let mut a = agent(t0, vec![Permission::View]);
    let acts = a.on_control(t0, &c.hello(t0).data).unwrap();
    use prost::Message;
    let ack = acts
        .iter()
        .find_map(|x| match x {
            AgentAction::Send(Outgoing { data, .. }) => {
                match rapport_protocol::v1::ControlMessage::decode(data.as_slice())
                    .ok()?
                    .body
                {
                    Some(rapport_protocol::v1::control_message::Body::SessionHelloAck(a)) => {
                        Some(a)
                    }
                    _ => None,
                }
            }
            _ => None,
        })
        .unwrap();
    assert!(ack.features.iter().any(|f| f == "trust.request"));
    assert!(ack.features.iter().any(|f| f == "auth.device"));
}

#[test]
fn trust_requests_wait_for_an_answer_and_are_limited() {
    use rapport_protocol::v1::TrustOutcome;
    let t0 = Instant::now();
    let mut a = agent(t0, vec![Permission::Input]);
    // Before the session started: ignored.
    assert!(a.on_control(t0, &trust_request("x")).unwrap().is_empty());
    let (_c, mut a, _) = handshake(t0, vec![Permission::Input]);
    assert_eq!(
        a.on_control(t0, &trust_request("Laptop")).unwrap(),
        vec![AgentAction::TrustRequest {
            name: "Laptop".into()
        }]
    );
    assert!(a.trust_pending());
    // A second one while the first is pending is refused at once.
    let acts = a.on_control(t0, &trust_request("again")).unwrap();
    assert_eq!(trust_outcomes(&acts), vec![TrustOutcome::TrustNotAllowed]);
    assert_eq!(
        trust_outcomes(&a.trust_answer(TrustOutcome::TrustDeclined)),
        vec![TrustOutcome::TrustDeclined]
    );
    // No pending request: nothing to answer.
    assert!(a.trust_answer(TrustOutcome::TrustGranted).is_empty());
    for _ in 1..rapport_session::agent::MAX_TRUST_REQUESTS {
        let acts = a.on_control(t0, &trust_request("n")).unwrap();
        assert!(matches!(acts[..], [AgentAction::TrustRequest { .. }]));
        a.trust_answer(TrustOutcome::TrustTimeout);
    }
    // The fourth in one session is refused.
    let acts = a.on_control(t0, &trust_request("n")).unwrap();
    assert_eq!(trust_outcomes(&acts), vec![TrustOutcome::TrustNotAllowed]);
}

#[test]
fn trust_remove_self_is_answered() {
    use rapport_protocol::v1::{TrustOutcome, TrustRemoveSelf, control_message::Body};
    let t0 = Instant::now();
    let (_c, mut a, _) = handshake(t0, vec![Permission::Input]);
    let raw = control_bytes(Body::TrustRemoveSelf(TrustRemoveSelf {}));
    assert_eq!(
        a.on_control(t0, &raw).unwrap(),
        vec![AgentAction::TrustRemoveSelf]
    );
    assert_eq!(
        trust_outcomes(&a.trust_answer(TrustOutcome::TrustRemoved)),
        vec![TrustOutcome::TrustRemoved]
    );
}

#[test]
fn paused_input_is_dropped_and_keys_are_released_once() {
    let t0 = Instant::now();
    let (c, mut a, _) = handshake(t0, vec![Permission::View, Permission::Input]);
    assert_eq!(a.pause_input(true), vec![AgentAction::ReleaseAll]);
    assert!(a.pause_input(true).is_empty());
    assert!(a.input_paused());
    assert!(
        a.on_input(t0, &c.key(0x04, true, None).data)
            .unwrap()
            .is_empty()
    );
    assert!(
        a.on_input(t0, &c.mouse_move(1, 5, 5).data)
            .unwrap()
            .is_empty()
    );
    assert!(a.pause_input(false).is_empty());
    assert_eq!(
        a.on_input(t0, &c.key(0x04, true, None).data).unwrap(),
        vec![AgentAction::Inject(InputCommand::Key {
            hid_usage: 0x04,
            down: true
        })]
    );
}
