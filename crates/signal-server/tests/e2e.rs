//! End-to-end tests: a real server on 127.0.0.1 and WebSocket clients.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use prost::Message as _;
use rapport_crypto::identity::{IdentityKey, sign_login, sign_register};
use rapport_protocol::v1::{
    ClientHello, ConnectAccept, ConnectRequest, Error as ErrorMsg, ErrorCode, Heartbeat, Login,
    PeerEnvelope, Register, Sealed, SessionEstablished, SignalMessage, TurnRefresh, VersionInfo,
    WatchPresence, peer_envelope, signal_message::Body,
};
use rapport_signal_server::config::{Config, FileConfig, Limits, RegistrationMode, TurnSecret};
use rapport_signal_server::invite;
use rapport_signal_server::server::{self, SUBPROTOCOL};
use rapport_signal_server::store::NewInvite;
use rapport_signal_server::store::{SqliteStore, Store};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// A server in open registration mode (most tests are not about invites).
async fn start(tweak: impl FnOnce(&mut Limits)) -> SocketAddr {
    start_in(RegistrationMode::Open, tweak).await.0
}

async fn start_in(
    mode: RegistrationMode,
    tweak: impl FnOnce(&mut Limits),
) -> (SocketAddr, Arc<SqliteStore>) {
    let file: FileConfig = toml::from_str(
        r#"
        database = ":memory:"
        server_id = "test"
        min_client_version = "0.2.0"
        [turn]
        secret_files = ["unused"]
        [[turn.servers]]
        region = "usw"
        urls = ["turn:turn.example:3478?transport=udp"]
        "#,
    )
    .expect("toml");
    let mut cfg = Config::from_file(file, TurnSecret::new(b"secret".to_vec())).expect("config");
    tweak(&mut cfg.limits);
    cfg.registration = mode;
    let db = Arc::new(SqliteStore::in_memory().expect("db"));
    let store: Arc<dyn Store> = db.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(server::serve(cfg, store, listener, std::future::pending()));
    (addr, db)
}

async fn connect(addr: SocketAddr) -> Ws {
    let mut req = format!("ws://{addr}/v1/ws")
        .into_client_request()
        .expect("request");
    req.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(SUBPROTOCOL),
    );
    tokio_tungstenite::connect_async(req)
        .await
        .expect("connect")
        .0
}

async fn send(ws: &mut Ws, body: Body) {
    let msg = SignalMessage { body: Some(body) };
    ws.send(Message::Binary(msg.encode_to_vec().into()))
        .await
        .expect("send");
}

/// Next signal message, or `None` once the server closed the connection.
async fn recv(ws: &mut Ws) -> Option<Body> {
    loop {
        let frame = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("server answered in time");
        match frame {
            Some(Ok(Message::Binary(b))) => {
                return SignalMessage::decode(b).expect("valid message").body;
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            _ => return None,
        }
    }
}

async fn expect_error(ws: &mut Ws, code: ErrorCode) {
    match recv(ws).await {
        Some(Body::Error(e)) => assert_eq!(e.code(), code, "{e:?}"),
        other => panic!("expected {code:?}, got {other:?}"),
    }
}

async fn expect_closed(ws: &mut Ws) {
    assert!(recv(ws).await.is_none(), "connection should be closed");
}

fn version(major: u32, client: &str) -> VersionInfo {
    VersionInfo {
        protocol_major: major,
        protocol_minor: 0,
        client_version: client.into(),
        ..Default::default()
    }
}

/// Reads `ServerHello`, sends `ClientHello`; returns the server nonce.
async fn hello(ws: &mut Ws, v: VersionInfo) -> Vec<u8> {
    let Some(Body::ServerHello(h)) = recv(ws).await else {
        panic!("expected ServerHello");
    };
    assert_eq!(h.nonce.len(), 32);
    send(
        ws,
        Body::ClientHello(ClientHello {
            version: Some(v),
            locale: "zh-CN".into(),
        }),
    )
    .await;
    h.nonce
}

struct Device {
    key: IdentityKey,
    id: String,
    ws: Ws,
}

async fn register(addr: SocketAddr) -> Device {
    let key = IdentityKey::generate().expect("key");
    let mut ws = connect(addr).await;
    let nonce = hello(&mut ws, version(1, "0.2.0")).await;
    send(
        &mut ws,
        Body::Register(Register {
            device_pk: key.public_key().to_bytes().to_vec(),
            signature: sign_register(&key, &nonce)
                .expect("sign")
                .to_bytes()
                .to_vec(),
            invite_code: String::new(),
        }),
    )
    .await;
    let Some(Body::Registered(r)) = recv(&mut ws).await else {
        panic!("expected Registered");
    };
    Device {
        key,
        id: r.device_id,
        ws,
    }
}

async fn login(addr: SocketAddr, key: &IdentityKey, id: &str) -> Ws {
    let mut ws = connect(addr).await;
    let nonce = hello(&mut ws, version(1, "0.2.0")).await;
    send(
        &mut ws,
        Body::Login(Login {
            device_id: id.into(),
            device_pk: key.public_key().to_bytes().to_vec(),
            signature: sign_login(key, &nonce, id)
                .expect("sign")
                .to_bytes()
                .to_vec(),
        }),
    )
    .await;
    ws
}

fn envelope(sid: u8, to: &str, body: peer_envelope::Body) -> Body {
    Body::Peer(PeerEnvelope {
        session_id: vec![sid; 16],
        from_device_id: "99999999990".into(), // forged; the server overwrites it
        to_device_id: to.into(),
        body: Some(body),
        ..Default::default()
    })
}

fn connect_request(to: &str) -> peer_envelope::Body {
    peer_envelope::Body::ConnectRequest(
        ConnectRequest {
            target_device_id: to.into(),
            controller_pk: vec![5; 32],
            ..Default::default()
        }
        .encode_to_vec(),
    )
}

fn accept() -> peer_envelope::Body {
    peer_envelope::Body::ConnectAccept(ConnectAccept::default().encode_to_vec())
}

/// Sends a heartbeat and waits for its ack, skipping TURN credentials and
/// peer envelopes; returns how many peer envelopes it skipped. Once it
/// returns, everything sent before it on `ws` has been handled.
async fn heartbeat(ws: &mut Ws) -> usize {
    send(ws, Body::Heartbeat(Heartbeat {})).await;
    let mut skipped = 0;
    loop {
        match recv(ws).await {
            Some(Body::HeartbeatAck(_)) => return skipped,
            Some(Body::Peer(_)) => skipped += 1,
            Some(Body::TurnCredentials(_)) => {}
            other => panic!("unexpected {other:?}"),
        }
    }
}

async fn peer(ws: &mut Ws) -> PeerEnvelope {
    match recv(ws).await {
        Some(Body::Peer(e)) => e,
        other => panic!("expected a peer envelope, got {other:?}"),
    }
}

#[tokio::test]
async fn register_login_and_replace() {
    let addr = start(|_| {}).await;
    let mut d = register(addr).await;
    assert_eq!(d.id.len(), 11);

    let mut again = login(addr, &d.key, &d.id).await;
    let Some(Body::LoggedIn(l)) = recv(&mut again).await else {
        panic!("expected LoggedIn");
    };
    assert_eq!(l.device_id, d.id);
    assert_eq!((l.heartbeat_interval_s, l.session_ttl_s), (30, 90));
    // The older connection is replaced.
    expect_error(&mut d.ws, ErrorCode::ReplacedByNewLogin).await;

    send(&mut again, Body::Heartbeat(Heartbeat {})).await;
    assert!(matches!(
        recv(&mut again).await,
        Some(Body::HeartbeatAck(_))
    ));
}

#[tokio::test]
async fn registering_the_same_key_again_returns_the_same_id() {
    let addr = start(|_| {}).await;
    let d = register(addr).await;
    let mut ws = connect(addr).await;
    let nonce = hello(&mut ws, version(1, "0.2.0")).await;
    send(
        &mut ws,
        Body::Register(Register {
            device_pk: d.key.public_key().to_bytes().to_vec(),
            signature: sign_register(&d.key, &nonce)
                .expect("sign")
                .to_bytes()
                .to_vec(),
            invite_code: String::new(),
        }),
    )
    .await;
    let Some(Body::Registered(r)) = recv(&mut ws).await else {
        panic!("expected Registered");
    };
    assert_eq!(r.device_id, d.id);
}

#[tokio::test]
async fn full_session_flow() {
    let addr = start(|_| {}).await;
    let mut c = register(addr).await;
    let mut a = register(addr).await;

    send(&mut c.ws, envelope(1, &a.id, connect_request(&a.id))).await;
    let req = peer(&mut a.ws).await;
    assert_eq!(req.from_device_id, c.id, "server overwrites from_device_id");
    let ctx = req.peer_context.expect("server adds PeerContext");
    assert_eq!(ctx.controller_device_id, c.id);
    assert_eq!(ctx.controller_ip, "127.0.0.1");
    // The ConnectRequest bytes arrive unchanged.
    assert_eq!(Some(connect_request(&a.id)), req.body);

    send(&mut a.ws, envelope(1, &c.id, accept())).await;
    let acc = peer(&mut c.ws).await;
    assert_eq!(acc.from_device_id, a.id);
    // Both get TURN credentials for the session.
    for ws in [&mut c.ws, &mut a.ws] {
        let Some(Body::TurnCredentials(t)) = recv(ws).await else {
            panic!("expected TurnCredentials");
        };
        assert_eq!(t.session_id, vec![1; 16]);
        assert_eq!(t.servers.len(), 1);
        assert!(!t.password.is_empty());
    }

    let sealed = peer_envelope::Body::Sealed(Sealed {
        seq: 0,
        ciphertext: vec![7; 100],
    });
    send(&mut c.ws, envelope(1, &a.id, sealed.clone())).await;
    assert_eq!(peer(&mut a.ws).await.body, Some(sealed));

    // TURN refresh re-issues to both.
    send(
        &mut c.ws,
        Body::TurnRefresh(TurnRefresh {
            session_id: vec![1; 16],
        }),
    )
    .await;
    for ws in [&mut c.ws, &mut a.ws] {
        assert!(matches!(recv(ws).await, Some(Body::TurnCredentials(_))));
    }
}

#[tokio::test]
async fn outsiders_cannot_inject_into_a_session() {
    let addr = start(|_| {}).await;
    let mut c = register(addr).await;
    let mut a = register(addr).await;
    let mut x = register(addr).await;
    send(&mut c.ws, envelope(1, &a.id, connect_request(&a.id))).await;
    peer(&mut a.ws).await;
    // X knows the session ID and targets A, pretending to be C.
    send(
        &mut x.ws,
        envelope(1, &a.id, peer_envelope::Body::Sealed(Sealed::default())),
    )
    .await;
    expect_error(&mut x.ws, ErrorCode::SessionUnknown).await;
    // X answers in A's place.
    send(&mut x.ws, envelope(1, &c.id, accept())).await;
    expect_error(&mut x.ws, ErrorCode::SessionUnknown).await;
}

#[tokio::test]
async fn offline_target() {
    let addr = start(|_| {}).await;
    let mut c = register(addr).await;
    let a = register(addr).await;
    drop(a.ws);
    tokio::time::sleep(Duration::from_millis(200)).await;
    send(&mut c.ws, envelope(1, &a.id, connect_request(&a.id))).await;
    expect_error(&mut c.ws, ErrorCode::PeerOffline).await;
    // A valid ID that was never registered looks the same.
    send(
        &mut c.ws,
        envelope(2, "34567890123", connect_request("34567890123")),
    )
    .await;
    expect_error(&mut c.ws, ErrorCode::PeerOffline).await;
}

#[tokio::test]
async fn presence_watch_needs_a_recent_accepted_session() {
    let addr = start(|_| {}).await;
    let mut c = register(addr).await;
    let mut a = register(addr).await;
    let watch = |id: &str| {
        Body::WatchPresence(WatchPresence {
            device_id: id.into(),
        })
    };
    send(&mut c.ws, watch(&a.id)).await;
    expect_error(&mut c.ws, ErrorCode::NotAllowed).await;

    send(&mut c.ws, envelope(1, &a.id, connect_request(&a.id))).await;
    peer(&mut a.ws).await;
    send(&mut a.ws, envelope(1, &c.id, accept())).await;
    peer(&mut c.ws).await;
    assert!(matches!(
        recv(&mut c.ws).await,
        Some(Body::TurnCredentials(_))
    ));

    // An accept alone (before any password check) does not allow watching.
    send(&mut c.ws, watch(&a.id)).await;
    expect_error(&mut c.ws, ErrorCode::NotAllowed).await;

    // A reports a completed authentication; S consumes it.
    send(
        &mut a.ws,
        envelope(
            1,
            &c.id,
            peer_envelope::Body::SessionEstablished(SessionEstablished {}),
        ),
    )
    .await;
    // Once A's heartbeat is answered, its previous message was handled.
    heartbeat(&mut a.ws).await;
    send(&mut c.ws, watch(&a.id)).await;
    let Some(Body::Presence(p)) = recv(&mut c.ws).await else {
        panic!("expected Presence");
    };
    assert!(p.online);
    drop(a.ws);
    let Some(Body::Presence(p)) = recv(&mut c.ws).await else {
        panic!("expected Presence");
    };
    assert_eq!((p.device_id.as_str(), p.online), (a.id.as_str(), false));
    let _a2 = login(addr, &a.key, &a.id).await;
    let Some(Body::Presence(p)) = recv(&mut c.ws).await else {
        panic!("expected Presence");
    };
    assert!(p.online);
}

#[tokio::test]
async fn bad_and_replayed_signatures() {
    let addr = start(|_| {}).await;
    let d = register(addr).await;

    // Register with a signature over a different nonce.
    let key = IdentityKey::generate().expect("key");
    let mut ws = connect(addr).await;
    hello(&mut ws, version(1, "0.2.0")).await;
    send(
        &mut ws,
        Body::Register(Register {
            device_pk: key.public_key().to_bytes().to_vec(),
            signature: sign_register(&key, &[0; 32])
                .expect("sign")
                .to_bytes()
                .to_vec(),
            invite_code: String::new(),
        }),
    )
    .await;
    expect_error(&mut ws, ErrorCode::InvalidSignature).await;
    expect_closed(&mut ws).await;

    // Replay a Login signed for an earlier connection's nonce.
    let mut first = connect(addr).await;
    let old_nonce = hello(&mut first, version(1, "0.2.0")).await;
    let old_sig = sign_login(&d.key, &old_nonce, &d.id).expect("sign");
    let mut ws = connect(addr).await;
    hello(&mut ws, version(1, "0.2.0")).await;
    send(
        &mut ws,
        Body::Login(Login {
            device_id: d.id.clone(),
            device_pk: d.key.public_key().to_bytes().to_vec(),
            signature: old_sig.to_bytes().to_vec(),
        }),
    )
    .await;
    expect_error(&mut ws, ErrorCode::InvalidSignature).await;
}

#[tokio::test]
async fn unknown_id_and_wrong_key_look_the_same() {
    let addr = start(|_| {}).await;
    let d = register(addr).await;
    let other = IdentityKey::generate().expect("key");
    // Valid signature by another key for d's ID.
    let mut ws = login(addr, &other, &d.id).await;
    let wrong_key = recv(&mut ws).await;
    // A well-formed ID nobody registered.
    let mut ws = login(addr, &other, "34567890123").await;
    let unknown = recv(&mut ws).await;
    // The whole message is identical, debug text included.
    assert_eq!(wrong_key, unknown);
    assert_eq!(
        unknown,
        Some(Body::Error(ErrorMsg {
            code: ErrorCode::DeviceUnknown.into(),
            ..Default::default()
        }))
    );
}

#[tokio::test]
async fn version_checks() {
    let addr = start(|_| {}).await;
    let mut ws = connect(addr).await;
    hello(&mut ws, version(2, "0.2.0")).await;
    expect_error(&mut ws, ErrorCode::ProtocolUnsupported).await;
    expect_closed(&mut ws).await;

    let mut ws = connect(addr).await;
    hello(&mut ws, version(1, "0.1.9")).await;
    expect_error(&mut ws, ErrorCode::UpgradeRequired).await;

    let mut ws = connect(addr).await;
    hello(&mut ws, version(1, "not-semver")).await;
    expect_error(&mut ws, ErrorCode::MalformedMessage).await;
}

#[tokio::test]
async fn malformed_and_oversized_frames_close_the_connection() {
    let addr = start(|_| {}).await;

    let mut ws = connect(addr).await;
    recv(&mut ws).await;
    ws.send(Message::Binary(vec![0xff; 10].into()))
        .await
        .expect("send");
    expect_error(&mut ws, ErrorCode::MalformedMessage).await;
    expect_closed(&mut ws).await;

    let mut ws = connect(addr).await;
    recv(&mut ws).await;
    ws.send(Message::Text("hello".into())).await.expect("send");
    expect_closed(&mut ws).await;

    let mut ws = connect(addr).await;
    recv(&mut ws).await;
    let _ = ws.send(Message::Binary(vec![0; 70 * 1024].into())).await;
    expect_closed(&mut ws).await;

    // A message other than ClientHello first.
    let mut ws = connect(addr).await;
    recv(&mut ws).await;
    send(&mut ws, Body::Heartbeat(Heartbeat {})).await;
    expect_error(&mut ws, ErrorCode::UnexpectedMessage).await;
}

#[tokio::test]
async fn forged_peer_context_and_mismatched_target_are_handled() {
    let addr = start(|_| {}).await;
    let mut c = register(addr).await;
    let mut a = register(addr).await;
    let mut body = envelope(1, &a.id, connect_request(&a.id));
    if let Body::Peer(e) = &mut body {
        e.peer_context = Some(rapport_protocol::v1::PeerContext {
            controller_device_id: "forged".into(),
            controller_ip: "6.6.6.6".into(),
            controller_country: "XX".into(),
        });
    }
    send(&mut c.ws, body).await;
    let ctx = peer(&mut a.ws).await.peer_context.expect("context");
    assert_eq!(ctx.controller_device_id, c.id);
    assert_eq!(ctx.controller_ip, "127.0.0.1");

    // ConnectRequest naming another target than the envelope: fatal.
    send(
        &mut c.ws,
        envelope(2, &a.id, connect_request("34567890123")),
    )
    .await;
    expect_error(&mut c.ws, ErrorCode::MalformedMessage).await;
    expect_closed(&mut c.ws).await;
}

#[tokio::test]
async fn handshake_timeout() {
    let addr = start(|l| l.handshake_timeout_s = 1).await;
    let mut ws = connect(addr).await;
    recv(&mut ws).await;
    expect_error(&mut ws, ErrorCode::RegistrationTimeout).await;
}

#[tokio::test]
async fn registration_rate_limit() {
    let addr = start(|l| l.registrations_per_ip_per_hour = 2).await;
    register(addr).await;
    register(addr).await;
    let key = IdentityKey::generate().expect("key");
    let mut ws = connect(addr).await;
    let nonce = hello(&mut ws, version(1, "0.2.0")).await;
    send(
        &mut ws,
        Body::Register(Register {
            device_pk: key.public_key().to_bytes().to_vec(),
            signature: sign_register(&key, &nonce)
                .expect("sign")
                .to_bytes()
                .to_vec(),
            invite_code: String::new(),
        }),
    )
    .await;
    expect_error(&mut ws, ErrorCode::RateLimited).await;
}

#[tokio::test]
async fn message_rate_limit() {
    let addr = start(|l| {
        l.message_burst = 5;
        l.messages_per_s = 1;
    })
    .await;
    let mut d = register(addr).await;
    for _ in 0..10 {
        send(&mut d.ws, Body::Heartbeat(Heartbeat {})).await;
    }
    let mut acks = 0;
    loop {
        match recv(&mut d.ws).await {
            Some(Body::HeartbeatAck(_)) => acks += 1,
            Some(Body::Error(e)) => {
                assert_eq!(e.code(), ErrorCode::RateLimited);
                break;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    // Hello and Register used 2 of the burst of 5.
    assert_eq!(acks, 3);
    expect_closed(&mut d.ws).await;
}

#[tokio::test]
async fn missing_subprotocol_is_refused() {
    let addr = start(|_| {}).await;
    let err = tokio_tungstenite::connect_async(format!("ws://{addr}/v1/ws")).await;
    assert!(err.is_err());
}

#[tokio::test]
async fn per_ip_connection_limit() {
    let addr = start(|l| l.max_connections_per_ip = 2).await;
    let _a = connect(addr).await;
    let _b = connect(addr).await;
    let mut req = format!("ws://{addr}/v1/ws")
        .into_client_request()
        .expect("request");
    req.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(SUBPROTOCOL),
    );
    assert!(tokio_tungstenite::connect_async(req).await.is_err());
}

#[tokio::test]
async fn idle_connection_is_closed_and_goes_offline() {
    let addr = start(|l| l.session_ttl_s = 1).await;
    let mut c = register(addr).await;
    let mut a = register(addr).await;
    // Keep C alive; A stays silent past its TTL.
    tokio::time::sleep(Duration::from_millis(600)).await;
    send(&mut c.ws, Body::Heartbeat(Heartbeat {})).await;
    assert!(matches!(recv(&mut c.ws).await, Some(Body::HeartbeatAck(_))));
    expect_closed(&mut a.ws).await;
    send(&mut c.ws, envelope(1, &a.id, connect_request(&a.id))).await;
    expect_error(&mut c.ws, ErrorCode::PeerOffline).await;
}

#[tokio::test]
async fn a_device_that_stops_reading_is_disconnected() {
    let addr = start(|l| {
        l.messages_per_s = 10_000;
        l.message_burst = 10_000;
    })
    .await;
    let mut x = register(addr).await;
    let mut y = register(addr).await;
    send(&mut x.ws, envelope(1, &y.id, connect_request(&y.id))).await;
    // Y answers and reports authentication (so the pre-auth cap does not
    // apply), then never reads again.
    peer(&mut y.ws).await;
    send(&mut y.ws, envelope(1, &x.id, accept())).await;
    peer(&mut x.ws).await;
    send(
        &mut y.ws,
        envelope(
            1,
            &x.id,
            peer_envelope::Body::SessionEstablished(SessionEstablished {}),
        ),
    )
    .await;
    heartbeat(&mut y.ws).await;
    let filler = envelope(
        1,
        &y.id,
        peer_envelope::Body::Sealed(Sealed {
            seq: 0,
            ciphertext: vec![0xab; 60 * 1024],
        }),
    );
    let started = tokio::time::Instant::now();
    let mut sent = 0u32;
    loop {
        send(&mut x.ws, filler.clone()).await;
        sent += 1;
        // Poll X's inbox without blocking.
        if let Ok(Some(Ok(Message::Binary(b)))) =
            tokio::time::timeout(Duration::from_millis(1), x.ws.next()).await
        {
            match SignalMessage::decode(b).expect("valid").body {
                Some(Body::Error(e)) if e.code() == ErrorCode::PeerOffline => break,
                Some(Body::TurnCredentials(_)) => {}
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "Y was never dropped ({sent} frames sent)"
        );
    }
    // Y's connection was closed by the server: draining it ends.
    let drained = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(Ok(_)) = y.ws.next().await {}
    })
    .await;
    assert!(drained.is_ok(), "Y's connection is still open");
}

#[tokio::test]
async fn unauthenticated_flood_is_capped_and_target_stays_online() {
    let addr = start(|l| {
        l.messages_per_s = 10_000;
        l.message_burst = 10_000;
    })
    .await;
    let mut x = register(addr).await;
    let mut y = register(addr).await;
    send(&mut x.ws, envelope(1, &y.id, connect_request(&y.id))).await;
    peer(&mut y.ws).await;
    send(&mut y.ws, envelope(1, &x.id, accept())).await;
    peer(&mut x.ws).await;
    // Y does not read while X floods without having authenticated.
    let filler = envelope(
        1,
        &y.id,
        peer_envelope::Body::Sealed(Sealed {
            seq: 0,
            ciphertext: vec![0xab; 60 * 1024],
        }),
    );
    for _ in 0..200 {
        send(&mut x.ws, filler.clone()).await;
    }
    let mut capped = false;
    for _ in 0..200 {
        match recv(&mut x.ws).await {
            Some(Body::Error(e)) if e.code() == ErrorCode::RateLimited => {
                capped = true;
                break;
            }
            Some(Body::TurnCredentials(_)) => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(capped, "pre-auth traffic was not capped");
    // Y is still connected, and at most 64 KiB (one 60 KiB frame) reached it.
    assert_eq!(heartbeat(&mut y.ws).await, 1);
}

/// Sends `Register` with `invite_code`; returns the answer.
async fn try_register(addr: SocketAddr, key: &IdentityKey, invite_code: &str) -> Option<Body> {
    let mut ws = connect(addr).await;
    let nonce = hello(&mut ws, version(1, "0.2.0")).await;
    send(
        &mut ws,
        Body::Register(Register {
            device_pk: key.public_key().to_bytes().to_vec(),
            signature: sign_register(key, &nonce)
                .expect("sign")
                .to_bytes()
                .to_vec(),
            invite_code: invite_code.into(),
        }),
    )
    .await;
    let answer = recv(&mut ws).await;
    if matches!(answer, Some(Body::Error(_))) {
        expect_closed(&mut ws).await;
    }
    answer
}

fn error_code(answer: Option<Body>) -> ErrorCode {
    match answer {
        Some(Body::Error(e)) => e.code(),
        other => panic!("expected an error, got {other:?}"),
    }
}

fn registered(answer: Option<Body>) -> String {
    match answer {
        Some(Body::Registered(r)) => r.device_id,
        other => panic!("expected Registered, got {other:?}"),
    }
}

/// Creates an invite the way the admin command does; returns the code.
fn new_invite(db: &SqliteStore, uses: u32) -> String {
    let code = invite::generate().expect("rng");
    db.create_invite(
        &NewInvite {
            hash: invite::hash(&code),
            uses,
            expires_at_s: u64::MAX / 2,
            note: String::new(),
        },
        "test",
        0,
    )
    .expect("stored");
    code.display().to_string()
}

#[tokio::test]
async fn invite_mode_needs_a_usable_code() {
    let (addr, db) = start_in(RegistrationMode::Invite, |l| {
        l.registrations_per_ip_per_hour = 10;
    })
    .await;
    let code = new_invite(&db, 1);
    let a = IdentityKey::generate().expect("key");
    let b = IdentityKey::generate().expect("key");

    assert_eq!(
        error_code(try_register(addr, &a, "").await),
        ErrorCode::InviteRequired
    );
    assert_eq!(
        error_code(try_register(addr, &a, "2345-6789-ABCD-EFGH").await),
        ErrorCode::InviteInvalid
    );
    assert_eq!(
        error_code(try_register(addr, &a, "x").await),
        ErrorCode::InviteInvalid
    );
    // Lower case and without dashes is the same code.
    let id = registered(try_register(addr, &a, &code.replace('-', "").to_lowercase()).await);

    // Used up: another device cannot register with it.
    assert_eq!(
        error_code(try_register(addr, &b, &code).await),
        ErrorCode::InviteInvalid
    );
    // The registered key gets its ID back without any code.
    assert_eq!(registered(try_register(addr, &a, "").await), id);
    // And logs in as usual.
    let mut ws = login(addr, &a, &id).await;
    assert!(matches!(recv(&mut ws).await, Some(Body::LoggedIn(l)) if l.device_id == id));
}

#[tokio::test]
async fn invite_errors_count_towards_the_registration_limit() {
    let (addr, db) = start_in(RegistrationMode::Invite, |l| {
        l.registrations_per_ip_per_hour = 2;
    })
    .await;
    let code = new_invite(&db, 1);
    let key = IdentityKey::generate().expect("key");
    assert_eq!(
        error_code(try_register(addr, &key, "").await),
        ErrorCode::InviteRequired
    );
    assert_eq!(
        error_code(try_register(addr, &key, "2345-6789-ABCD-EFGH").await),
        ErrorCode::InviteInvalid
    );
    assert_eq!(
        error_code(try_register(addr, &key, &code).await),
        ErrorCode::RateLimited
    );
    // The refused attempt did not use the invite.
    assert_eq!(db.invites().expect("list")[0].uses_left, 1);
}

#[tokio::test]
async fn an_allowed_key_registers_without_a_code() {
    let (addr, db) = start_in(RegistrationMode::Invite, |_| {}).await;
    let key = IdentityKey::generate().expect("key");
    db.allow_key(
        &key.public_key().to_bytes(),
        Some("12345678903"),
        "",
        "test",
        0,
    )
    .expect("allowed");
    assert_eq!(
        registered(try_register(addr, &key, "").await),
        "12345678903"
    );
}
