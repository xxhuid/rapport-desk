//! The session's recovery rules over a real connection that breaks
//! (`docs/stage2-ice-recovery-design.md` §12.9). SDP and candidates are
//! handed over directly; the signaling part has its own tests.

// Helpers outside `#[test]` functions panic on failure too: a test file.
#![allow(clippy::unwrap_used)]

#[path = "common/path.rs"]
mod path;

use path::{Path, To};
use rapport_protocol::v1::{DisplayInfo, Permission};
use rapport_session::recovery::{Attempts, RestartGate};
use rapport_session::{
    AgentAction, AgentSession, Cause, ControllerEvent, ControllerSession, Outgoing,
};
use rapport_transport::{Channel, Event, Peer, Role, TransportConfig};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::Receiver;

/// What the client and the agent do around their sessions.
struct Both {
    path: Path,
    ctrl: Peer,
    crx: Receiver<Event>,
    agent: Peer,
    arx: Receiver<Event>,
    c: ControllerSession,
    a: AgentSession,
    attempts: Option<Attempts>,
    gate: RestartGate,
    restarts: u32,
    log: Vec<(Instant, Seen)>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Seen {
    Ready,
    ControllerInterrupted(Cause),
    ControllerResumed,
    AgentInterrupted(Cause),
    AgentResumed,
    Lost,
    Key(u32),
}

impl Both {
    async fn start() -> Self {
        let cfg = |role| {
            let mut c = TransportConfig::new(role);
            c.udp_addrs = vec!["127.0.0.1:0".into()];
            c
        };
        let (ctrl, crx) = Peer::new(cfg(Role::Controller)).await.unwrap();
        let (agent, arx) = Peer::new(cfg(Role::Agent)).await.unwrap();
        let offer = ctrl.create_offer().await.unwrap();
        let answer = agent.accept_offer(&offer).await.unwrap();
        ctrl.accept_answer(&answer).await.unwrap();
        let now = Instant::now();
        let display = DisplayInfo {
            display_id: 1,
            ..Default::default()
        };
        let both = vec![Permission::View, Permission::Input];
        let mut s = Self {
            path: Path::default(),
            ctrl,
            crx,
            agent,
            arx,
            c: ControllerSession::new(now, both.clone(), 1),
            a: AgentSession::new(now, vec![display], 1, both),
            attempts: None,
            gate: RestartGate::default(),
            restarts: 0,
            log: Vec::new(),
        };
        s.until(Seen::Ready, 15).await;
        // The first pings go through before anything breaks.
        s.run(Duration::from_secs(1)).await;
        s
    }

    fn cut(&self, end: To, cut: bool) {
        self.path.cut(end, cut);
    }

    async fn key(&self, hid: u32) {
        let o = self.c.key(hid, true, None);
        self.ctrl.send(o.channel, &o.data).await.unwrap();
    }

    /// Runs until `what` happens and returns when.
    async fn until(&mut self, what: Seen, limit_s: u64) -> Instant {
        let from = self.log.len();
        let deadline = Instant::now() + Duration::from_secs(limit_s);
        loop {
            if let Some((t, _)) = self.log[from..].iter().find(|(_, s)| *s == what) {
                return *t;
            }
            assert!(Instant::now() < deadline, "no {what:?}: {:?}", self.log);
            self.step().await;
        }
    }

    async fn run(&mut self, d: Duration) {
        let end = Instant::now() + d;
        while Instant::now() < end {
            self.step().await;
        }
    }

    fn count(&self, what: Seen) -> usize {
        self.log.iter().filter(|(_, s)| *s == what).count()
    }

    fn controller_interruptions(&self) -> usize {
        self.log
            .iter()
            .filter(|(_, s)| matches!(s, Seen::ControllerInterrupted(_)))
            .count()
    }

    async fn step(&mut self) {
        tokio::select! {
            e = self.crx.recv() => self.at_controller(e.expect("events")).await,
            e = self.arx.recv() => self.at_agent(e.expect("events")).await,
            () = tokio::time::sleep(Duration::from_millis(20)) => {}
        }
        let (c, a) = (self.ctrl.traffic().await, self.agent.traffic().await);
        let now = Instant::now();
        if let Some(t) = c {
            self.c.on_traffic(now, t.bytes, t.checks);
        }
        if let Some(t) = a {
            let acts = self.a.on_traffic(now, t.bytes, t.checks);
            self.agent_actions(acts).await;
        }
        let ev = self.c.tick(now);
        self.controller_events(ev).await;
        let acts = self.a.tick(now);
        self.agent_actions(acts).await;
        if self.attempts.as_mut().is_some_and(|a| a.due(now)) {
            self.restart().await;
        }
    }

    async fn restart(&mut self) {
        self.restarts += 1;
        let offer = self.ctrl.ice_restart_offer().await.unwrap();
        self.c.restart_sent();
        assert!(self.gate.allow(Instant::now()));
        let acts = self.a.interrupt(Instant::now(), Cause::PeerRestart);
        self.agent_actions(acts).await;
        let answer = self.agent.accept_ice_restart(&offer).await.unwrap();
        self.a.restart_accepted();
        self.ctrl.accept_answer(&answer).await.unwrap();
        if let Some(a) = self.attempts.as_mut() {
            a.answered(Instant::now());
        }
    }

    async fn at_controller(&mut self, e: Event) {
        let now = Instant::now();
        let ev = match e {
            Event::LocalCandidate(c) => {
                let c = self.path.through(To::Controller, c).await;
                let _ = self.agent.add_remote_candidate(c).await;
                return;
            }
            Event::ChannelOpen(Channel::Control) => {
                let hello = self.c.hello(now);
                self.send(&hello, To::Agent).await;
                return;
            }
            Event::Connected if self.ctrl.has_path().await => self.c.reconnected(now),
            Event::Data { data, .. } => self.c.on_control(now, &data).unwrap(),
            Event::Failed => self.c.interrupt(now, Cause::IceFailed),
            _ => return,
        };
        self.controller_events(ev).await;
    }

    async fn at_agent(&mut self, e: Event) {
        let now = Instant::now();
        let acts = match e {
            Event::LocalCandidate(c) => {
                let c = self.path.through(To::Agent, c).await;
                let _ = self.ctrl.add_remote_candidate(c).await;
                return;
            }
            Event::Connected if self.agent.has_path().await => self.a.reconnected(now),
            Event::Data {
                channel: Channel::Input,
                data,
            } => self.a.on_input(now, &data).unwrap(),
            Event::Data { data, .. } => self.a.on_control(now, &data).unwrap(),
            Event::Failed => self.a.interrupt(now, Cause::IceFailed),
            _ => return,
        };
        self.agent_actions(acts).await;
    }

    async fn controller_events(&mut self, ev: Vec<ControllerEvent>) {
        for e in ev {
            let now = Instant::now();
            let seen = match e {
                ControllerEvent::Send(o) => {
                    self.send(&o, To::Agent).await;
                    continue;
                }
                ControllerEvent::Ready { .. } => Seen::Ready,
                ControllerEvent::Interrupted(cause) => {
                    self.attempts = Some(Attempts::new(now));
                    Seen::ControllerInterrupted(cause)
                }
                ControllerEvent::Resumed => {
                    self.attempts = None;
                    Seen::ControllerResumed
                }
                ControllerEvent::SessionLost => Seen::Lost,
                _ => continue,
            };
            self.log.push((now, seen));
        }
    }

    async fn agent_actions(&mut self, acts: Vec<AgentAction>) {
        use rapport_session::agent::InputCommand;
        for a in acts {
            let seen = match a {
                AgentAction::Send(o) => {
                    self.send(&o, To::Controller).await;
                    continue;
                }
                AgentAction::Interrupted(cause) => Seen::AgentInterrupted(cause),
                AgentAction::Resumed => Seen::AgentResumed,
                AgentAction::SessionLost => Seen::Lost,
                AgentAction::Inject(InputCommand::Key { hid_usage, .. }) => Seen::Key(hid_usage),
                _ => continue,
            };
            self.log.push((Instant::now(), seen));
        }
    }

    async fn send(&self, o: &Outgoing, to: To) {
        let peer = match to {
            To::Agent => &self.ctrl,
            To::Controller => &self.agent,
        };
        peer.send(o.channel, &o.data).await.unwrap();
    }
}

/// Recovery design §13.2: packets get lost, but the path works all the time.
/// `control` stands still for seconds now and then; that is no break.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn packet_loss_is_no_interruption() {
    let mut sessions = tokio::task::JoinSet::new();
    for _ in 0..10 {
        sessions.spawn(async {
            let mut s = Both::start().await;
            s.path.lose(100);
            s.run(Duration::from_secs(35)).await;
            s.log
        });
    }
    while let Some(log) = sessions.join_next().await {
        let log = log.unwrap();
        assert!(log.iter().all(|(_, s)| *s == Seen::Ready), "{log:?}");
    }
}

/// Connectivity checks alone are no sign of life: ICE connects again and
/// again, but nothing else gets through, and both sides give up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checks_without_data_end_the_session() {
    let mut s = Both::start().await;
    s.path.only_stun();
    let cut = Instant::now();
    let at = s
        .until(Seen::ControllerInterrupted(Cause::NoData), 10)
        .await;
    assert!(at - cut < Duration::from_secs(4), "{:?}", at - cut);
    let deadline = cut + Duration::from_secs(30);
    while s.count(Seen::Lost) < 2 && Instant::now() < deadline {
        s.step().await;
    }
    assert_eq!(s.count(Seen::Lost), 2, "{:?}", s.log);
}

/// Only what the agent sends is lost: nothing arrives at the controller.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_controller_notices_that_it_hears_nothing() {
    let mut s = Both::start().await;
    s.cut(To::Controller, true);
    let cut = Instant::now();
    let at = s
        .until(Seen::ControllerInterrupted(Cause::NoData), 10)
        .await;
    assert!(at - cut < Duration::from_millis(3500), "{:?}", at - cut);
    s.cut(To::Controller, false);
    s.until(Seen::ControllerResumed, 10).await;
    s.run(Duration::from_secs(3)).await;
    assert_eq!(s.controller_interruptions(), 1, "{:?}", s.log);
}

/// Both directions break and come back 8 s later. The picture must not wait
/// for `control`, and what was typed as the path broke must not arrive late.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_outage_is_over_once_ice_connects() {
    let mut s = Both::start().await;
    s.key(4).await;
    s.until(Seen::Key(4), 5).await;
    s.cut(To::Agent, true);
    s.cut(To::Controller, true);
    s.key(5).await;
    s.run(Duration::from_secs(8)).await;
    assert_eq!(s.controller_interruptions(), 1);
    assert_eq!(s.count(Seen::ControllerResumed), 0);
    s.cut(To::Agent, false);
    s.cut(To::Controller, false);
    let back = Instant::now();
    let c = s.until(Seen::ControllerResumed, 10).await;
    // The restart under way still connects: its candidates are known.
    assert!(c - back < Duration::from_secs(5), "{:?}", c - back);
    s.key(6).await;
    // Longer than the retransmission takes: no second interruption.
    s.until(Seen::Key(6), 20).await;
    s.run(Duration::from_secs(5)).await;
    assert_eq!(s.count(Seen::AgentResumed), 1, "{:?}", s.log);
    assert_eq!(s.controller_interruptions(), 1, "{:?}", s.log);
    assert_eq!(s.count(Seen::Key(5)), 0, "typed before the break");
    assert_eq!(s.count(Seen::Lost), 0);
}

/// Field test 2026-12-13, 14:51: only what the controller sends is lost, so
/// it still hears the agent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_controller_notices_that_the_agent_does_not_hear_it() {
    let mut s = Both::start().await;
    s.cut(To::Agent, true);
    let cut = Instant::now();
    let at = s
        .until(Seen::ControllerInterrupted(Cause::NoPong), 10)
        .await;
    let after = at - cut;
    assert!(after < Duration::from_millis(6500), "{after:?}");
    // Messages of the agent do not end it.
    s.run(Duration::from_secs(3)).await;
    assert_eq!(s.count(Seen::ControllerResumed), 0, "{:?}", s.log);
    s.cut(To::Agent, false);
    s.until(Seen::ControllerResumed, 10).await;
    s.run(Duration::from_secs(10)).await;
    assert_eq!(s.controller_interruptions(), 1, "{:?}", s.log);
    assert_eq!(s.count(Seen::Lost), 0);
    assert!(s.restarts >= 1);
}
