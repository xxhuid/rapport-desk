//! ICE restart on a running connection (`docs/stage2-ice-recovery-design.md`
//! §5): the controller's restart offer keeps the DTLS fingerprint, the
//! agent answers it, candidates are exchanged again, and the data channels
//! carry on.

// Helpers outside `#[test]` functions panic on failure too: a test file.
#![allow(clippy::unwrap_used)]

use rapport_transport::{
    Channel, Event, IceServer, Peer, Role, TransportConfig, TransportError, sdp_fingerprint,
};
use std::time::Duration;
use tokio::sync::mpsc::Receiver;

const TIMEOUT: Duration = Duration::from_secs(15);

fn cfg(role: Role) -> TransportConfig {
    let mut c = TransportConfig::new(role);
    c.udp_addrs = vec!["127.0.0.1:0".into()];
    c
}

async fn next(rx: &mut Receiver<Event>) -> Event {
    tokio::time::timeout(TIMEOUT, rx.recv())
        .await
        .expect("an event in time")
        .expect("events")
}

/// Trickles any candidates both ways for half a second; other events are
/// dropped.
async fn pump_quietly(
    ctrl: &Peer,
    crx: &mut Receiver<Event>,
    agent: &Peer,
    arx: &mut Receiver<Event>,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    loop {
        tokio::select! {
            Some(e) = crx.recv() => if let Event::LocalCandidate(c) = e {
                let _ = agent.add_remote_candidate(c).await;
            },
            Some(e) = arx.recv() => if let Event::LocalCandidate(c) = e {
                let _ = ctrl.add_remote_candidate(c).await;
            },
            _ = tokio::time::sleep_until(deadline) => return,
        }
    }
}

async fn connected_pair() -> (Peer, Receiver<Event>, Peer, Receiver<Event>) {
    let (ctrl, mut crx) = Peer::new(cfg(Role::Controller)).await.unwrap();
    let (agent, mut arx) = Peer::new(cfg(Role::Agent)).await.unwrap();
    let offer = ctrl.create_offer().await.unwrap();
    let answer = agent.accept_offer(&offer).await.unwrap();
    ctrl.accept_answer(&answer).await.unwrap();
    let (mut c_up, mut a_up) = (false, false);
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    while !(c_up && a_up) {
        tokio::select! {
            e = crx.recv() => match e.expect("events") {
                Event::LocalCandidate(c) => { let _ = agent.add_remote_candidate(c).await; }
                Event::ChannelOpen(Channel::Control) => c_up = true,
                _ => {}
            },
            e = arx.recv() => match e.expect("events") {
                Event::LocalCandidate(c) => { let _ = ctrl.add_remote_candidate(c).await; }
                Event::ChannelOpen(Channel::Control) => a_up = true,
                _ => {}
            },
            _ = tokio::time::sleep_until(deadline) => panic!("not connected in time"),
        }
    }
    (ctrl, crx, agent, arx)
}

async fn round_trip(ctrl: &Peer, arx: &mut Receiver<Event>, msg: &[u8]) {
    ctrl.send(Channel::Control, msg).await.unwrap();
    loop {
        if let Event::Data { channel, data } = next(arx).await
            && channel == Channel::Control
        {
            assert_eq!(data, msg);
            break;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_keeps_the_connection_and_its_fingerprint() {
    let (ctrl, mut crx, agent, mut arx) = connected_pair().await;
    round_trip(&ctrl, &mut arx, b"before").await;
    let fp = ctrl.local_fingerprint().await.unwrap();

    for attempt in 0..2 {
        let offer = ctrl.ice_restart_offer().await.unwrap();
        // The agent checks this against the session's start (§5.3).
        assert_eq!(sdp_fingerprint(&offer).unwrap(), fp, "attempt {attempt}");
        let answer = agent.accept_ice_restart(&offer).await.unwrap();
        ctrl.accept_answer(&answer).await.unwrap();
        // The library reuses its gathered candidates and puts them in the
        // restart SDPs; trickled ones, if any, are still exchanged.
        assert!(offer.contains("a=candidate") && answer.contains("a=candidate"));
        pump_quietly(&ctrl, &mut crx, &agent, &mut arx).await;
        round_trip(&ctrl, &mut arx, format!("after {attempt}").as_bytes()).await;
    }
    // Still the same DTLS session: the agent's certificate is unchanged.
    let afp = agent.local_fingerprint().await.unwrap();
    ctrl.verify_remote_fingerprint(&afp).await.unwrap();
    ctrl.close().await.unwrap();
    agent.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_each_side_may_do_its_part() {
    let (ctrl, _crx) = Peer::new(cfg(Role::Controller)).await.unwrap();
    let (agent, _arx) = Peer::new(cfg(Role::Agent)).await.unwrap();
    assert!(matches!(
        agent.ice_restart_offer().await,
        Err(TransportError::WrongRole(_))
    ));
    assert!(matches!(
        ctrl.accept_ice_restart("v=0").await,
        Err(TransportError::WrongRole(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_ice_servers_keep_the_connection() {
    let (ctrl, mut crx, agent, mut arx) = connected_pair().await;
    let servers = vec![IceServer {
        region: "test".into(),
        urls: vec!["stun:198.51.100.1:3478".into()],
        username: String::new(),
        credential: String::new(),
    }];
    ctrl.set_ice_servers(&servers).await.unwrap();
    agent.set_ice_servers(&servers).await.unwrap();
    let fp = ctrl.local_fingerprint().await.unwrap();
    let offer = ctrl.ice_restart_offer().await.unwrap();
    assert_eq!(sdp_fingerprint(&offer).unwrap(), fp);
    let answer = agent.accept_ice_restart(&offer).await.unwrap();
    ctrl.accept_answer(&answer).await.unwrap();
    pump_quietly(&ctrl, &mut crx, &agent, &mut arx).await;
    round_trip(&ctrl, &mut arx, b"after new servers").await;
}
