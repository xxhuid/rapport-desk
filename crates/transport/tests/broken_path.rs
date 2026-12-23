//! ICE restart after the path really broke (`docs/stage2-ice-recovery-design.md`
//! §12.2, §12.9): the relay lost its allocations, or packets stopped.

// Helpers outside `#[test]` functions panic on failure too: a test file.
#![allow(clippy::unwrap_used)]

mod common;

use common::path::{Path, To};
use common::{PASSWORD, TurnServer, USER};
use rapport_transport::{Channel, Event, IceCandidate, IceServer, Peer, Role, TransportConfig};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::Receiver;

const TIMEOUT: Duration = Duration::from_secs(15);

/// How candidates reach the other side.
enum Via<'a> {
    /// Relay candidates only, so that every pair needs an allocation.
    Relay,
    Path(&'a Path),
}

impl Via<'_> {
    async fn pass(&self, owner: To, c: IceCandidate) -> Option<IceCandidate> {
        match self {
            Via::Relay => c.candidate.contains(" typ relay").then_some(c),
            Via::Path(p) => Some(p.through(owner, c).await),
        }
    }
}

struct Pair {
    ctrl: Peer,
    crx: Receiver<Event>,
    agent: Peer,
    arx: Receiver<Event>,
}

impl Pair {
    async fn connect(servers: Vec<IceServer>, via: &Via<'_>) -> Self {
        let cfg = |role| {
            let mut c = TransportConfig::new(role);
            c.udp_addrs = vec!["127.0.0.1:0".into()];
            c.allow_loopback_turn = true;
            c.ice_servers = servers.clone();
            c
        };
        let (ctrl, crx) = Peer::new(cfg(Role::Controller)).await.unwrap();
        let (agent, arx) = Peer::new(cfg(Role::Agent)).await.unwrap();
        let offer = ctrl.create_offer().await.unwrap();
        let answer = agent.accept_offer(&offer).await.unwrap();
        ctrl.accept_answer(&answer).await.unwrap();
        let mut p = Self {
            ctrl,
            crx,
            agent,
            arx,
        };
        let mut open = Vec::new();
        let up = p
            .run(via, TIMEOUT, |at, e| {
                if *e == Event::ChannelOpen(Channel::Control) {
                    open.push(at);
                }
                open.len() == 2
            })
            .await;
        assert!(up, "connected in time");
        p
    }

    /// Exchanges candidates until `done` says so of an event (`true`) or
    /// `limit` passes.
    async fn run(
        &mut self,
        via: &Via<'_>,
        limit: Duration,
        mut done: impl FnMut(To, &Event) -> bool,
    ) -> bool {
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            let (at, e) = tokio::select! {
                e = self.crx.recv() => (To::Controller, e.expect("events")),
                e = self.arx.recv() => (To::Agent, e.expect("events")),
                () = tokio::time::sleep_until(deadline) => return false,
            };
            if done(at, &e) {
                return true;
            }
            if let Event::LocalCandidate(c) = e
                && let Some(c) = via.pass(at, c).await
            {
                let other = if at == To::Agent {
                    &self.ctrl
                } else {
                    &self.agent
                };
                let _ = other.add_remote_candidate(c).await;
            }
        }
    }

    async fn restart(&self) {
        let offer = self.ctrl.ice_restart_offer().await.unwrap();
        let answer = self.agent.accept_ice_restart(&offer).await.unwrap();
        self.ctrl.accept_answer(&answer).await.unwrap();
    }

    /// Whether `msg` gets from the controller to the agent within `limit`.
    async fn delivers(&mut self, via: &Via<'_>, msg: &[u8], limit: Duration) -> bool {
        self.ctrl.send(Channel::Control, msg).await.unwrap();
        self.run(
            via,
            limit,
            |to, e| matches!(e, Event::Data { data, .. } if to == To::Agent && data == msg),
        )
        .await
    }

    async fn close(self) {
        self.ctrl.close().await.unwrap();
        self.agent.close().await.unwrap();
    }
}

fn servers(turn: &TurnServer, transport: &str) -> Vec<IceServer> {
    vec![IceServer {
        region: "test".into(),
        urls: vec![turn.url(transport)],
        username: USER.into(),
        credential: PASSWORD.into(),
    }]
}

/// Field test 2026-12-13, 14:40: coturn restarted, and restarts that kept
/// the old allocations never connected again.
async fn a_restarted_relay(transport: &str) {
    let turn = TurnServer::start().await;
    let mut p = Pair::connect(servers(&turn, transport), &Via::Relay).await;
    assert!(p.delivers(&Via::Relay, b"before", TIMEOUT).await);
    turn.restart();
    let lost = p
        .delivers(&Via::Relay, b"lost", Duration::from_secs(1))
        .await;
    assert!(!lost, "the path went with the allocations");
    p.restart().await;
    assert!(
        p.delivers(&Via::Relay, b"after", TIMEOUT).await,
        "connected again"
    );
    // Not over a direct path the SDP may have named.
    for peer in [&p.ctrl, &p.agent] {
        let path = peer.path().await.expect("a path");
        assert!(path.relay.is_some(), "through new allocations: {path:?}");
    }
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_allocates_again_on_a_restarted_udp_relay() {
    a_restarted_relay("udp").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_allocates_again_on_a_restarted_tcp_relay() {
    a_restarted_relay("tcp").await;
}

/// Each restart is a new local sender for the TURN bridge: none may be
/// turned away in a long session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_restart_gets_its_tcp_relay() {
    let turn = TurnServer::start().await;
    let mut p = Pair::connect(servers(&turn, "tcp"), &Via::Relay).await;
    for i in 0..5 {
        // The controller's attempts are at least this far apart (§12.3).
        let _ = p
            .run(&Via::Relay, Duration::from_secs(4), |_, _| false)
            .await;
        p.restart().await;
        let msg = format!("restart {i}");
        assert!(
            p.delivers(&Via::Relay, msg.as_bytes(), TIMEOUT).await,
            "{msg}"
        );
        let (made, _) = turn.counts();
        assert!(made >= 2 * (i + 2), "{msg}: {made} allocations");
        // As the heartbeat does: a message that got through at the first try
        // resets the library's retransmission timer, which `msg`, sent into
        // the restart, had doubled.
        assert!(p.delivers(&Via::Relay, b"beat", TIMEOUT).await, "{msg}");
    }
    // Nothing piles up on the server while it can be reached.
    let (made, released) = turn.counts();
    assert!(made - released <= 4, "{made} made, {released} released");
    p.close().await;
}

/// Everything lost for a while, then a restart once packets pass again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_reconnects_after_an_outage() {
    let path = Path::default();
    let via = Via::Path(&path);
    let mut p = Pair::connect(Vec::new(), &via).await;
    assert!(p.delivers(&via, b"before", TIMEOUT).await);
    path.cut(To::Agent, true);
    path.cut(To::Controller, true);
    // Until a session notices, with a message a second as the heartbeat
    // sends them.
    for _ in 0..4 {
        assert!(!p.delivers(&via, b"lost", Duration::from_secs(1)).await);
    }
    path.cut(To::Agent, false);
    path.cut(To::Controller, false);
    p.restart().await;
    // A channel that lost nothing works at once. `control` waits for the
    // library's retransmission timer, which doubles with every loss (1, 3,
    // 7, 15, 31 s after the first): design §12.12.
    let t = Instant::now();
    let mut cursor = false;
    while !cursor && t.elapsed() < TIMEOUT {
        p.agent.send(Channel::Cursor, b"cursor").await.unwrap();
        cursor = p
            .run(&via, Duration::from_millis(250), |at, e| {
                at == To::Controller && matches!(e, Event::Data { data, .. } if data == b"cursor")
            })
            .await;
    }
    assert!(cursor, "connected again");
    assert!(p.delivers(&via, b"after", TIMEOUT).await, "nothing is lost");
    p.close().await;
}
