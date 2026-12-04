//! Two peers in one process over loopback UDP: negotiation, fingerprints,
//! every data channel in both directions, and video frames.

use rapport_transport::{Channel, Event, Peer, Role, TransportConfig, TransportError};
use std::time::Duration;
use tokio::sync::mpsc::Receiver;

const TIMEOUT: Duration = Duration::from_secs(15);

fn cfg(role: Role) -> TransportConfig {
    let mut c = TransportConfig::new(role);
    c.udp_addrs = vec!["127.0.0.1:0".into()];
    c
}

/// Waits for an event matching `pred`, returning it; other events are kept
/// in `seen` so later waits can find them.
async fn wait_for(
    rx: &mut Receiver<Event>,
    seen: &mut Vec<Event>,
    pred: impl Fn(&Event) -> bool,
) -> Event {
    if let Some(i) = seen.iter().position(&pred) {
        return seen.remove(i);
    }
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    loop {
        let e = tokio::time::timeout_at(deadline, rx.recv())
            .await
            .expect("timed out waiting for event")
            .expect("event channel closed");
        if pred(&e) {
            return e;
        }
        seen.push(e);
    }
}

/// A fake H.264 access unit: start code, NAL header, recognisable payload.
fn frame(i: u8, keyframe: bool) -> Vec<u8> {
    let mut f = vec![0, 0, 0, 1, if keyframe { 0x65 } else { 0x41 }];
    // Large enough to be split across several RTP packets (FU-A).
    f.extend((0..4000u32).map(|n| (n as u8).wrapping_add(i) | 1));
    f
}

/// Strips Annex-B start codes so frames compare independently of whether a
/// 3- or 4-byte start code was used.
fn nal_body(data: &[u8]) -> &[u8] {
    let mut i = 0;
    while i + 3 <= data.len() {
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            return &data[i + 3..];
        }
        i += 1;
    }
    data
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn controller_and_agent_talk_over_loopback() {
    let (ctrl, mut crx) = Peer::new(cfg(Role::Controller)).await.unwrap();
    let (agent, mut arx) = Peer::new(cfg(Role::Agent)).await.unwrap();
    let (mut cseen, mut aseen) = (Vec::new(), Vec::new());

    // Non-trickle negotiation (all candidates inside the SDP).
    ctrl.create_offer().await.unwrap();
    let offer = ctrl.local_sdp_after_gathering(TIMEOUT).await.unwrap();
    agent.accept_offer(&offer).await.unwrap();
    let answer = agent.local_sdp_after_gathering(TIMEOUT).await.unwrap();
    ctrl.accept_answer(&answer).await.unwrap();

    wait_for(&mut crx, &mut cseen, |e| *e == Event::Connected).await;
    wait_for(&mut arx, &mut aseen, |e| *e == Event::Connected).await;

    // Every channel open on both sides.
    for ch in Channel::ALL {
        wait_for(&mut crx, &mut cseen, |e| *e == Event::ChannelOpen(ch)).await;
        wait_for(&mut arx, &mut aseen, |e| *e == Event::ChannelOpen(ch)).await;
    }

    // Fingerprints: each side's certificate matches the other's SDP value;
    // a wrong expected value is rejected.
    let cfp = ctrl.local_fingerprint().await.unwrap();
    let afp = agent.local_fingerprint().await.unwrap();
    ctrl.verify_remote_fingerprint(&afp).await.unwrap();
    agent.verify_remote_fingerprint(&cfp).await.unwrap();
    let mut wrong = afp;
    wrong[0] ^= 1;
    assert!(matches!(
        ctrl.verify_remote_fingerprint(&wrong).await,
        Err(TransportError::FingerprintMismatch)
    ));

    // Data in both directions on every channel. The cursor channel is
    // unreliable, but loopback does not drop packets.
    for ch in Channel::ALL {
        let c2a = format!("c2a {}", ch.label()).into_bytes();
        let a2c = format!("a2c {}", ch.label()).into_bytes();
        ctrl.send(ch, &c2a).await.unwrap();
        agent.send(ch, &a2c).await.unwrap();
        let got = wait_for(
            &mut arx,
            &mut aseen,
            |e| matches!(e, Event::Data { channel, .. } if *channel == ch),
        )
        .await;
        assert_eq!(
            got,
            Event::Data {
                channel: ch,
                data: c2a
            }
        );
        let got = wait_for(
            &mut crx,
            &mut cseen,
            |e| matches!(e, Event::Data { channel, .. } if *channel == ch),
        )
        .await;
        assert_eq!(
            got,
            Event::Data {
                channel: ch,
                data: a2c
            }
        );
    }

    // Video: the agent sends frames; the controller receives whole frames.
    // Only the controller may receive and only the agent may send.
    assert!(matches!(
        ctrl.send_video(&frame(0, true), Duration::from_millis(16))
            .await,
        Err(TransportError::WrongRole(Role::Agent))
    ));
    let sent: Vec<Vec<u8>> = (0..10u8).map(|i| frame(i, i == 0)).collect();
    for f in &sent {
        agent
            .send_video(f, Duration::from_millis(16))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(16)).await;
    }
    let mut received = 0;
    while received < 8 {
        let e = wait_for(&mut crx, &mut cseen, |e| {
            matches!(e, Event::VideoFrame { .. })
        })
        .await;
        let Event::VideoFrame { data, .. } = e else {
            unreachable!()
        };
        assert!(
            sent.iter().any(|s| nal_body(s) == nal_body(&data)),
            "received frame does not match any sent frame ({} bytes)",
            data.len()
        );
        received += 1;
    }

    // A keyframe far larger than 64 RTP packets (webrtc-rs's SampleBuilder
    // used to drop such frames silently) arrives whole.
    let mut big = vec![0, 0, 0, 1, 0x65];
    big.extend((0..150_000u32).map(|n| (n % 251) as u8 | 1));
    agent
        .send_video(&big, Duration::from_millis(16))
        .await
        .unwrap();
    let e = wait_for(
        &mut crx,
        &mut cseen,
        |e| matches!(e, Event::VideoFrame { data, .. } if data.len() > 100_000),
    )
    .await;
    let Event::VideoFrame { data, .. } = e else {
        unreachable!()
    };
    assert_eq!(nal_body(&data), nal_body(&big));

    // The estimate exists and is within the configured range.
    let bwe = agent.bandwidth_estimate_bps();
    assert!((300_000..=20_000_000).contains(&bwe), "estimate {bwe}");

    ctrl.close().await.unwrap();
    agent.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roles_are_enforced() {
    let (agent, _rx) = Peer::new(cfg(Role::Agent)).await.unwrap();
    assert!(matches!(
        agent.create_offer().await,
        Err(TransportError::WrongRole(Role::Controller))
    ));
    let (ctrl, _rx) = Peer::new(cfg(Role::Controller)).await.unwrap();
    assert!(matches!(
        ctrl.accept_offer("v=0").await,
        Err(TransportError::WrongRole(Role::Agent))
    ));
    assert!(matches!(
        ctrl.send(Channel::Control, b"x").await,
        Err(TransportError::ChannelNotOpen(Channel::Control))
    ));
}
