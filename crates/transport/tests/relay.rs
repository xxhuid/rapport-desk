//! TURN over TCP through the local bridge, as the library sees it, and the
//! path a loopback connection reports (`docs/stage2-ice-recovery-design.md`
//! §3.2, §4.2).

use rapport_protocol::v1::PathType;
use rapport_transport::{Event, IceServer, Peer, Role, TransportConfig};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

const TIMEOUT: Duration = Duration::from_secs(15);

fn cfg(role: Role) -> TransportConfig {
    let mut c = TransportConfig::new(role);
    c.udp_addrs = vec!["127.0.0.1:0".into()];
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tcp_turn_url_reaches_the_server_over_tcp() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let mut c = cfg(Role::Controller);
    c.ice_servers = vec![IceServer {
        region: "test".into(),
        urls: vec![format!("turn:127.0.0.1:{port}?transport=tcp")],
        username: "1:abc:C".into(),
        credential: "secret".into(),
    }];
    let (ctrl, _rx) = Peer::new(c).await.unwrap();
    ctrl.create_offer().await.unwrap();
    // The library's TURN client sends an Allocate request (STUN method
    // 0x003), which the bridge carries over TCP unchanged.
    let (mut conn, _) = tokio::time::timeout(TIMEOUT, server.accept())
        .await
        .expect("the bridge connects")
        .unwrap();
    let mut head = [0u8; 20];
    tokio::time::timeout(TIMEOUT, conn.read_exact(&mut head))
        .await
        .expect("a STUN message")
        .unwrap();
    assert_eq!(&head[..2], &[0x00, 0x03], "Allocate request");
    assert_eq!(&head[4..8], &[0x21, 0x12, 0xA4, 0x42], "STUN magic cookie");
    ctrl.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_loopback_connection_is_on_the_lan() {
    let (ctrl, mut crx) = Peer::new(cfg(Role::Controller)).await.unwrap();
    let (agent, mut arx) = Peer::new(cfg(Role::Agent)).await.unwrap();
    assert_eq!(ctrl.path().await, None, "no pair selected yet");
    ctrl.create_offer().await.unwrap();
    let offer = ctrl.local_sdp_after_gathering(TIMEOUT).await.unwrap();
    agent.accept_offer(&offer).await.unwrap();
    let answer = agent.local_sdp_after_gathering(TIMEOUT).await.unwrap();
    ctrl.accept_answer(&answer).await.unwrap();
    for rx in [&mut crx, &mut arx] {
        loop {
            let e = tokio::time::timeout(TIMEOUT, rx.recv())
                .await
                .expect("connected in time")
                .expect("events");
            if e == Event::Connected {
                break;
            }
        }
    }
    for p in [&ctrl, &agent] {
        let info = p.path().await.expect("a selected pair");
        assert_eq!(info.path, PathType::PathLan);
        assert_eq!(info.relay, None);
        assert!(info.relay_region.is_empty());
        let s = p.link_stats().await;
        assert_eq!(s.path.as_ref().map(|i| i.path), Some(PathType::PathLan));
        assert!(s.bytes_sent > 0 && s.bytes_received > 0, "{s:?}");
    }
    ctrl.close().await.unwrap();
    agent.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_turns_url_starts_tls_to_the_server() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let mut c = cfg(Role::Agent);
    c.ice_servers = vec![IceServer {
        region: "test".into(),
        urls: vec![format!("turns:127.0.0.1:{port}?transport=tcp")],
        username: "1:abc:A".into(),
        credential: "secret".into(),
    }];
    let (agent, _rx) = Peer::new(c).await.unwrap();
    // The agent gathers once it has a remote offer.
    let (ctrl, _crx) = Peer::new(cfg(Role::Controller)).await.unwrap();
    let offer = ctrl.create_offer().await.unwrap();
    agent.accept_offer(&offer).await.unwrap();
    let (mut conn, _) = tokio::time::timeout(TIMEOUT, server.accept())
        .await
        .expect("the bridge connects")
        .unwrap();
    // A TLS ClientHello: handshake record, TLS major version 3.
    let mut head = [0u8; 2];
    tokio::time::timeout(TIMEOUT, conn.read_exact(&mut head))
        .await
        .expect("a TLS record")
        .unwrap();
    assert_eq!(head, [0x16, 0x03]);
    agent.close().await.unwrap();
    ctrl.close().await.unwrap();
}
