//! Controller and agent sessions wired back-to-back in memory.

use rapport_input::{MouseButton, MouseEvent};
use rapport_protocol::Channel;
use rapport_protocol::v1::{DisplayInfo, NoticeKind, Permission, QualityMode, QualitySettings};
use rapport_session::agent::InputCommand;
use rapport_session::{
    AgentAction, AgentSession, Cause, ControllerEvent, ControllerSession, DATA_TIMEOUT, Outgoing,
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
    let dead = a.tick(t0 + DATA_TIMEOUT);
    assert_eq!(
        not_sends(&dead),
        vec![
            &AgentAction::ReleaseAll,
            &AgentAction::Interrupted(Cause::NoData)
        ]
    );
    assert!(a.is_recovering());
    // Only once; pings go on so the controller can answer.
    let later = a.tick(t0 + DATA_TIMEOUT * 2);
    assert!(not_sends(&later).is_empty());
    assert!(later.iter().any(|x| matches!(x, AgentAction::Send(_))));
    // No path reports while recovering.
    assert!(!a.path_report_due(t0 + DATA_TIMEOUT * 2));
}

#[test]
fn recovery_ends_with_the_next_control_message() {
    let t0 = Instant::now();
    let (mut c, mut a, _) = handshake(t0, vec![Permission::Input]);
    let t1 = t0 + DATA_TIMEOUT;
    assert!(
        c.tick(t1)
            .contains(&ControllerEvent::Interrupted(Cause::NoData))
    );
    assert_eq!(c.recovering_since(), Some(t1));
    assert!(not_sends(&a.tick(t1)).contains(&&AgentAction::Interrupted(Cause::NoData)));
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
fn the_controller_waits_thirty_seconds_and_the_agent_forty() {
    use rapport_session::recovery::{AGENT_RECOVERY_LIMIT, RECOVERY_LIMIT};
    let t0 = Instant::now();
    let (mut c, mut a, _) = handshake(t0, vec![Permission::Input]);
    let t1 = t0 + DATA_TIMEOUT;
    c.tick(t1);
    a.tick(t1);
    let ms = Duration::from_millis(1);
    let almost = t1 + RECOVERY_LIMIT - ms;
    assert!(!c.tick(almost).contains(&ControllerEvent::SessionLost));
    let almost = t1 + AGENT_RECOVERY_LIMIT - ms;
    assert!(!a.tick(almost).contains(&AgentAction::SessionLost));
    assert!(
        c.tick(t1 + RECOVERY_LIMIT)
            .contains(&ControllerEvent::SessionLost)
    );
    assert!(
        a.tick(t1 + AGENT_RECOVERY_LIMIT)
            .contains(&AgentAction::SessionLost)
    );
    // Then nothing at all.
    assert!(c.tick(t1 + RECOVERY_LIMIT * 2).is_empty());
    assert!(a.tick(t1 + AGENT_RECOVERY_LIMIT * 2).is_empty());
}

const S: Duration = Duration::from_secs(1);

/// The controller's ping due now, as the agent answers it.
fn answered_ping(c: &mut ControllerSession, a: &mut AgentSession, now: Instant) -> Vec<Outgoing> {
    c.tick(now)
        .into_iter()
        .filter_map(|e| match e {
            ControllerEvent::Send(o) => Some(a.on_control(now, &o.data).expect("a ping")),
            _ => None,
        })
        .flatten()
        .filter_map(|x| match x {
            AgentAction::Send(o) => Some(o),
            _ => None,
        })
        .collect()
}

/// Field test 2026-12-13, 14:51 (recovery design §12.5): the agent does not
/// hear the controller, which still hears the agent.
#[test]
fn unanswered_pings_interrupt_the_controller_though_it_hears_the_agent() {
    let t0 = Instant::now();
    let (mut c, mut a, _) = handshake(t0, vec![Permission::Input]);
    let mut interrupted = None;
    for s in 1..=10 {
        let now = t0 + S * s;
        // The controller's pings are lost; the agent's arrive.
        let ev = c.tick(now);
        if ev.contains(&ControllerEvent::Interrupted(Cause::NoPong)) {
            interrupted.get_or_insert(s);
        }
        let ev = to_controller(&mut c, now, &a.tick(now));
        assert!(!ev.contains(&ControllerEvent::Resumed), "at {s} s");
    }
    assert_eq!(interrupted, Some(6));
    assert!(c.recovering_since().is_some());
}

#[test]
fn only_an_answer_to_a_new_ping_ends_the_recovery() {
    let t0 = Instant::now();
    let (mut c, mut a, _) = handshake(t0, vec![Permission::Input]);
    let old = answered_ping(&mut c, &mut a, t0 + S);
    assert_eq!(old.len(), 1);
    let t1 = t0 + S * 2;
    assert_eq!(
        c.interrupt(t1, Cause::IceFailed),
        vec![ControllerEvent::Interrupted(Cause::IceFailed)]
    );
    // Late, from before the break.
    assert!(c.on_control(t1, &old[0].data).unwrap().is_empty());
    assert!(c.recovering_since().is_some());
    // The next ping does not wait for its turn.
    let new = answered_ping(&mut c, &mut a, t1);
    assert_eq!(new.len(), 1);
    // Keys let go meanwhile were not sent, ICE restart or not.
    let release = c.release_all();
    assert_eq!(
        c.on_control(t1, &new[0].data).unwrap(),
        vec![ControllerEvent::Resumed, ControllerEvent::Send(release)]
    );
}

/// Recovery design §12.12: `control` stays blocked for seconds after the
/// network returned.
#[test]
fn ice_connecting_after_a_restart_ends_the_recovery() {
    let t0 = Instant::now();
    let (mut c, mut a, _) = handshake(t0, vec![Permission::Input]);
    let t1 = t0 + DATA_TIMEOUT;
    c.tick(t1);
    a.tick(t1);
    // Without a restart it says nothing about the session.
    assert!(c.reconnected(t1).is_empty());
    assert!(a.reconnected(t1).is_empty());
    assert!(c.recovering_since().is_some() && a.is_recovering());

    c.restart_sent();
    a.restart_accepted();
    let t2 = t1 + S * 5;
    let release = c.release_all();
    assert_eq!(
        c.reconnected(t2),
        vec![ControllerEvent::Resumed, ControllerEvent::Send(release)]
    );
    assert_eq!(a.reconnected(t2), vec![AgentAction::Resumed]);
    // `control` may be blocked for 16 s while something arrives, no longer.
    let mut bytes = 0;
    let mut tick = |c: &mut ControllerSession, a: &mut AgentSession, now| {
        bytes += 100;
        c.on_traffic(now, bytes, bytes);
        assert!(a.on_traffic(now, bytes, bytes).is_empty());
        (c.tick(now), a.tick(now))
    };
    for s in 1..16 {
        let (ev, acts) = tick(&mut c, &mut a, t2 + S * s);
        assert!(
            !ev.iter()
                .any(|e| matches!(e, ControllerEvent::Interrupted(_)))
        );
        // The keys were released when the path broke, and none came since.
        assert!(not_sends(&acts).is_empty(), "at {s} s");
    }
    let (ev, acts) = tick(&mut c, &mut a, t2 + S * 16);
    assert!(ev.contains(&ControllerEvent::Interrupted(Cause::ControlStalled)));
    assert!(acts.contains(&AgentAction::Interrupted(Cause::ControlStalled)));
}

#[test]
fn a_path_lost_again_after_a_recovery_is_noticed_after_three_seconds() {
    let t0 = Instant::now();
    let (mut c, mut a, _) = handshake(t0, vec![Permission::Input]);
    let t1 = t0 + DATA_TIMEOUT;
    c.tick(t1);
    a.tick(t1);
    c.restart_sent();
    a.restart_accepted();
    c.reconnected(t1 + S);
    a.reconnected(t1 + S);
    let almost = t1 + S * 4 - Duration::from_millis(1);
    let gone = |c: &mut ControllerSession, a: &mut AgentSession, now| {
        (
            c.tick(now)
                .contains(&ControllerEvent::Interrupted(Cause::NoData)),
            a.tick(now)
                .contains(&AgentAction::Interrupted(Cause::NoData)),
        )
    };
    assert_eq!(gone(&mut c, &mut a, almost), (false, false));
    assert_eq!(gone(&mut c, &mut a, t1 + S * 4), (true, true));
}

/// Packet loss blocks `control`, but the path works (design §13.2).
#[test]
fn keys_are_released_while_messages_are_blocked_and_work_afterwards() {
    let t0 = Instant::now();
    let (c, mut a, _) = handshake(t0, vec![Permission::Input]);
    let down = c.key(4, true, None);
    assert_eq!(a.on_input(t0 + S, &down.data).unwrap().len(), 1);
    a.on_traffic(t0, 0, 0);
    let mut released = Vec::new();
    for s in 1..=10 {
        let now = t0 + S * s;
        a.on_traffic(now, u64::from(s), 0);
        if not_sends(&a.tick(now)).contains(&&AgentAction::ReleaseAll) {
            released.push(s);
        }
    }
    assert_eq!(released, [4], "once, 3 s after the last message");
    assert!(!a.is_recovering());
    let t = t0 + S * 11;
    assert_eq!(a.on_input(t, &down.data).unwrap().len(), 1);
    a.on_traffic(t + S * 3, 99, 0);
    assert!(a.tick(t + S * 3).contains(&AgentAction::ReleaseAll));
}

/// Review of PR #81: Shift was released at the agent, so an Enter typed
/// now must not arrive later without it.
#[test]
fn input_is_held_back_while_the_agent_does_not_answer() {
    let t0 = Instant::now();
    let (mut c, mut a, _) = handshake(t0, vec![Permission::Input]);
    let release = ControllerEvent::Send(c.release_all());
    c.on_traffic(t0, 0, 0);
    let mut released = Vec::new();
    for s in 1..=10u32 {
        let now = t0 + S * s;
        c.on_traffic(now, u64::from(s), u64::from(s));
        if c.tick(now).contains(&release) {
            released.push(s);
        }
        assert_eq!(c.input_held(), s >= 3, "at {s} s");
    }
    assert_eq!(released, [3], "once");
    assert!(c.recovering_since().is_none());
    // Any answer shows that messages get through again.
    let t = t0 + S * 11;
    let pong = answered_ping(&mut c, &mut a, t);
    assert!(c.on_control(t, &pong[0].data).unwrap().is_empty());
    assert!(!c.input_held());
    // Nothing is sent during a recovery either.
    c.interrupt(t, Cause::IceFailed);
    assert!(c.input_held());
}

/// The input was held back before the connection broke, too: once ICE is
/// back the user can type, without waiting for the first answer.
#[test]
fn input_held_back_before_a_break_is_free_after_the_recovery() {
    let t0 = Instant::now();
    let (mut c, _, _) = handshake(t0, vec![Permission::Input]);
    c.on_traffic(t0, 0, 0);
    for s in 1..=4u32 {
        c.on_traffic(t0 + S * s, u64::from(s), u64::from(s));
        c.tick(t0 + S * s);
    }
    assert!(c.input_held() && c.recovering_since().is_none());
    c.interrupt(t0 + S * 4, Cause::IceFailed);
    c.restart_sent();
    assert!(c.input_held());
    c.reconnected(t0 + S * 5);
    assert!(!c.input_held());
}

/// Only the way to the agent broke for a moment; the controller noticed
/// nothing and will not restart ICE.
#[test]
fn the_agent_goes_on_when_the_path_comes_back_by_itself() {
    let t0 = Instant::now();
    let start = || {
        let (_, mut a, _) = handshake(t0, vec![Permission::Input]);
        a.on_traffic(t0, 10, 0);
        a
    };
    let mut a = start();
    a.tick(t0 + S * 3);
    assert!(a.is_recovering());
    assert!(a.on_traffic(t0 + S * 4, 10, 0).is_empty());
    assert_eq!(a.on_traffic(t0 + S * 4, 11, 0), [AgentAction::Resumed]);
    // Bytes alone do not keep it going: 16 s after the last message.
    for s in 5..16 {
        a.on_traffic(t0 + S * s, 11 + u64::from(s), 0);
        a.tick(t0 + S * s);
        assert!(!a.is_recovering(), "at {s} s");
    }
    a.on_traffic(t0 + S * 16, 99, 0);
    a.tick(t0 + S * 16);
    assert!(a.is_recovering());
    assert!(a.on_traffic(t0 + S * 17, 100, 0).is_empty());

    // Nor do they bring back a session that heard nothing for so long, and
    // its 40 s do not start anew.
    let mut a = start();
    a.tick(t0 + S * 3);
    assert!(a.on_traffic(t0 + S * 16, 11, 0).is_empty());
    assert!(a.is_recovering());
    assert!(a.tick(t0 + S * 43).contains(&AgentAction::SessionLost));

    // Nor do they end a recovery with an ICE restart.
    let mut a = start();
    a.tick(t0 + S * 3);
    a.restart_accepted();
    assert!(a.on_traffic(t0 + S * 4, 11, 0).is_empty());
    assert!(a.is_recovering());
}

/// Checks get through, messages never do (review of PR #79, low 2).
#[test]
fn recoveries_that_bring_no_message_end_the_session() {
    let t0 = Instant::now();
    let (mut c, mut a, _) = handshake(t0, vec![Permission::Input]);
    let mut now = t0 + DATA_TIMEOUT;
    for _ in 0..3 {
        assert!(
            c.tick(now)
                .contains(&ControllerEvent::Interrupted(Cause::NoData))
        );
        assert!(
            a.tick(now)
                .contains(&AgentAction::Interrupted(Cause::NoData))
        );
        c.restart_sent();
        a.restart_accepted();
        c.reconnected(now);
        a.reconnected(now);
        now += DATA_TIMEOUT;
    }
    // The cause is reported for the log.
    let ev = c.tick(now);
    assert!(ev.ends_with(&[
        ControllerEvent::Interrupted(Cause::NoData),
        ControllerEvent::SessionLost
    ]));
    let acts = a.tick(now);
    assert_eq!(
        not_sends(&acts),
        [
            &AgentAction::ReleaseAll,
            &AgentAction::Interrupted(Cause::NoData),
            &AgentAction::SessionLost
        ]
    );
    assert!(c.tick(now + S).is_empty() && a.tick(now + S).is_empty());
}

/// Recovery design §12.13: a key pressed as the path broke arrives seconds
/// after the recovery.
#[test]
fn input_from_before_a_restart_is_not_injected() {
    let t0 = Instant::now();
    let (mut c, mut a, _) = handshake(t0, vec![Permission::Input]);
    let stale = c.key(0x28, true, None);
    let t1 = t0 + DATA_TIMEOUT;
    c.tick(t1);
    a.tick(t1);
    c.restart_sent();
    a.restart_accepted();
    assert!(a.reconnected(t1).contains(&AgentAction::Resumed));
    assert!(a.on_input(t1, &stale.data).unwrap().is_empty());
    let mark = c
        .reconnected(t1)
        .into_iter()
        .find_map(|e| match e {
            ControllerEvent::Send(o) => Some(o),
            _ => None,
        })
        .expect("a ReleaseAll");
    assert_eq!(mark.channel, Channel::Input);
    assert_eq!(
        a.on_input(t1, &mark.data).unwrap(),
        vec![AgentAction::ReleaseAll]
    );
    let new = c.key(4, true, None);
    assert_eq!(a.on_input(t1, &new.data).unwrap().len(), 1);
}

/// It sends no `ReleaseAll`, so its input would never get through.
#[test]
fn an_older_controller_keeps_its_input_after_a_restart() {
    use prost::Message;
    use rapport_protocol::v1::{ControlMessage, SessionHello, control_message::Body};
    let t0 = Instant::now();
    let mut a = agent(t0, vec![Permission::Input]);
    let hello = ControlMessage {
        body: Some(Body::SessionHello(SessionHello::default())),
    };
    a.on_control(t0, &hello.encode_to_vec()).unwrap();
    a.interrupt(t0, Cause::IceFailed);
    a.restart_accepted();
    a.reconnected(t0);
    let c = ControllerSession::new(t0, vec![], 1);
    let key = c.key(4, true, None);
    assert_eq!(a.on_input(t0, &key.data).unwrap().len(), 1);
}

#[test]
fn ice_failure_interrupts_at_once_but_only_an_active_session() {
    let t0 = Instant::now();
    let mut fresh = ControllerSession::new(t0, vec![Permission::View], 1);
    assert!(
        fresh.interrupt(t0, Cause::IceFailed).is_empty(),
        "not started"
    );
    let (mut c, mut a, _) = handshake(t0, vec![Permission::Input]);
    assert_eq!(
        c.interrupt(t0, Cause::IceFailed),
        vec![ControllerEvent::Interrupted(Cause::IceFailed)]
    );
    assert!(
        c.interrupt(t0, Cause::IceFailed).is_empty(),
        "already recovering"
    );
    assert_eq!(
        a.interrupt(t0, Cause::IceFailed),
        vec![
            AgentAction::ReleaseAll,
            AgentAction::Interrupted(Cause::IceFailed)
        ]
    );
    assert!(a.interrupt(t0, Cause::IceFailed).is_empty());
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

/// The signaling server names the regions, and they are logged.
#[test]
fn a_region_that_is_no_short_code_counts_as_unknown() {
    use rapport_session::path::checked_region;
    for (given, want) in [
        ("usw", "usw"),
        ("", ""),
        ("US-West", ""),
        ("x\nsession ended", ""),
        ("abcdefghijklmnopq", ""),
    ] {
        assert_eq!(checked_region(given.to_owned()), want);
    }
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
