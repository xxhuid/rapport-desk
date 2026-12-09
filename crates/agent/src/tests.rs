//! Signaling client and agent loop against the real signaling server and a
//! scripted fake server (`docs/stage2-agent-design.md` §9.1).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use prost::Message as _;
use rapport_crypto::IdentityKey;
use rapport_crypto::identity::sign_register;
use rapport_protocol::v1::{
    ClientHello, ConnectRequest, Error as ErrorMsg, ErrorCode, HeartbeatAck, LoggedIn,
    PeerEnvelope, Register, Registered, ServerHello, SignalMessage, peer_envelope,
    signal_message::Body,
};
use rapport_signal_server::config::{Config, FileConfig, TurnSecret};
use rapport_signal_server::server;
use rapport_signal_server::store::{SqliteStore, Store};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::http::HeaderValue;

use crate::run::version_info;
use crate::signal::url;
use crate::signal::{
    ClientConfig, DeviceIdStore, OfflineReason, SendError, SignalEvent, SignalHandle, Status,
    Timing, spawn,
};

const WAIT: Duration = Duration::from_secs(10);

#[derive(Default)]
struct MemIds(Mutex<Option<String>>);

impl DeviceIdStore for MemIds {
    fn device_id(&self) -> Option<String> {
        self.0.lock().unwrap().clone()
    }
    fn set_device_id(&self, id: Option<String>) -> std::io::Result<()> {
        *self.0.lock().unwrap() = id;
        Ok(())
    }
}

fn client_config(urls: &[String]) -> ClientConfig {
    ClientConfig {
        endpoints: urls.iter().map(|u| url::parse(u).unwrap()).collect(),
        version: version_info(),
        locale: "en".into(),
        timing: Timing {
            connect: Duration::from_secs(2),
            handshake: Duration::from_secs(2),
            stable_after: Duration::from_secs(60),
            upgrade_retry: Duration::from_secs(3600),
        },
    }
}

async fn real_server() -> String {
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
    .unwrap();
    let cfg = Config::from_file(file, TurnSecret::new(b"secret".to_vec())).unwrap();
    let store: Arc<dyn Store> = Arc::new(SqliteStore::in_memory().unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(server::serve(cfg, store, listener, std::future::pending()));
    format!("ws://{addr}/v1/ws")
}

async fn wait_status(h: &SignalHandle, want: impl Fn(&Status) -> bool) -> Status {
    let mut rx = h.status();
    tokio::time::timeout(WAIT, async {
        loop {
            let s = rx.borrow_and_update().clone();
            if want(&s) {
                return s;
            }
            rx.changed().await.unwrap();
        }
    })
    .await
    .expect("status reached in time")
}

async fn online(h: &SignalHandle) -> String {
    match wait_status(h, |s| matches!(s, Status::Online { .. })).await {
        Status::Online { device_id } => device_id,
        _ => unreachable!(),
    }
}

async fn next_event(rx: &mut mpsc::Receiver<SignalEvent>) -> SignalEvent {
    tokio::time::timeout(WAIT, rx.recv())
        .await
        .expect("event in time")
        .expect("client running")
}

#[tokio::test]
async fn registers_then_logs_in_with_the_same_id() {
    let url = real_server().await;
    let key = Arc::new(IdentityKey::generate().unwrap());
    let ids = Arc::new(MemIds::default());

    let (tx, mut rx) = mpsc::channel(16);
    let (h, task) = spawn(
        client_config(std::slice::from_ref(&url)),
        key.clone(),
        ids.clone(),
        tx,
    );
    let id = online(&h).await;
    assert_eq!(ids.device_id().as_deref(), Some(id.as_str()));
    assert_eq!(
        next_event(&mut rx).await,
        SignalEvent::DeviceIdAssigned {
            previous: None,
            device_id: id.clone()
        }
    );
    drop(h);
    tokio::time::timeout(WAIT, task).await.unwrap().unwrap();

    // Second start: logs in, no new assignment.
    let (tx, mut rx) = mpsc::channel(16);
    let (h, _task) = spawn(client_config(&[url]), key, ids, tx);
    assert_eq!(online(&h).await, id);
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn tries_the_next_address_when_one_is_down() {
    // A port that refuses connections.
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_url = format!("ws://{}/v1/ws", dead.local_addr().unwrap());
    drop(dead);
    let url = real_server().await;
    let (tx, _rx) = mpsc::channel(16);
    let (h, _task) = spawn(
        client_config(&[dead_url, url]),
        Arc::new(IdentityKey::generate().unwrap()),
        Arc::new(MemIds::default()),
        tx,
    );
    online(&h).await;
}

#[tokio::test]
async fn sending_while_offline_fails_fast() {
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_url = format!("ws://{}/v1/ws", dead.local_addr().unwrap());
    drop(dead);
    let (tx, _rx) = mpsc::channel(16);
    let (h, _task) = spawn(
        client_config(&[dead_url]),
        Arc::new(IdentityKey::generate().unwrap()),
        Arc::new(MemIds::default()),
        tx,
    );
    wait_status(&h, |s| *s == Status::Offline(OfflineReason::Disconnected)).await;
    let body = Body::Peer(PeerEnvelope::default());
    assert_eq!(h.send(body), Err(SendError::Offline));
}

// ---------------------------------------------------------------------------
// Scripted fake server
// ---------------------------------------------------------------------------

type ServerWs = WebSocketStream<TcpStream>;

/// Accepts connections and hands each one to the test.
async fn fake_server() -> (String, mpsc::Receiver<ServerWs>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel(8);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let cb = |_: &Request, mut resp: Response| {
                resp.headers_mut().insert(
                    "sec-websocket-protocol",
                    HeaderValue::from_static("rapport.v1"),
                );
                Ok(resp)
            };
            if let Ok(ws) = tokio_tungstenite::accept_hdr_async(stream, cb).await
                && tx.send(ws).await.is_err()
            {
                return;
            }
        }
    });
    (format!("ws://{addr}/v1/ws"), rx)
}

async fn accept(conns: &mut mpsc::Receiver<ServerWs>) -> ServerWs {
    tokio::time::timeout(WAIT, conns.recv())
        .await
        .expect("client connected in time")
        .unwrap()
}

async fn put(ws: &mut ServerWs, body: Body) {
    let m = SignalMessage { body: Some(body) }.encode_to_vec();
    ws.send(Message::Binary(m.into())).await.unwrap();
}

async fn take(ws: &mut ServerWs) -> Option<Body> {
    loop {
        match tokio::time::timeout(WAIT, ws.next())
            .await
            .expect("client spoke in time")
        {
            Some(Ok(Message::Binary(b))) => return SignalMessage::decode(b).unwrap().body,
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            _ => return None,
        }
    }
}

fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Sends `ServerHello`, expects `ClientHello`; returns the client's next
/// message (`Register` or `Login`).
async fn greet(ws: &mut ServerWs, server_time_s: u64) -> Body {
    put(
        ws,
        Body::ServerHello(ServerHello {
            server_time_s,
            nonce: vec![7; 32],
            min_protocol_major: 1,
            max_protocol_major: 1,
            ..Default::default()
        }),
    )
    .await;
    assert!(matches!(
        take(ws).await,
        Some(Body::ClientHello(ClientHello { .. }))
    ));
    take(ws).await.expect("register or login")
}

fn spawn_fake_client(
    url: &str,
    ids: Arc<MemIds>,
) -> (SignalHandle, mpsc::Receiver<SignalEvent>, Arc<IdentityKey>) {
    let key = Arc::new(IdentityKey::generate().unwrap());
    let (tx, rx) = mpsc::channel(16);
    let (h, _task) = spawn(client_config(&[url.to_owned()]), key.clone(), ids, tx);
    (h, rx, key)
}

#[tokio::test]
async fn registration_signature_is_valid() {
    let (url, mut conns) = fake_server().await;
    let (h, _rx, key) = spawn_fake_client(&url, Arc::new(MemIds::default()));
    let mut ws = accept(&mut conns).await;
    let Body::Register(Register {
        device_pk,
        signature,
        ..
    }) = greet(&mut ws, now_s()).await
    else {
        panic!("expected Register");
    };
    assert_eq!(device_pk, key.public_key().to_bytes());
    let expected = sign_register(&key, &[7; 32]).unwrap().to_bytes();
    assert_eq!(signature, expected);
    put(
        &mut ws,
        Body::Registered(Registered {
            device_id: "12345678903".into(),
        }),
    )
    .await;
    assert_eq!(online(&h).await, "12345678903");
}

#[tokio::test]
async fn invalid_assigned_id_is_refused() {
    let (url, mut conns) = fake_server().await;
    let ids = Arc::new(MemIds::default());
    let (h, _rx, _key) = spawn_fake_client(&url, ids.clone());
    let mut ws = accept(&mut conns).await;
    greet(&mut ws, now_s()).await;
    // Bad Luhn check digit.
    put(
        &mut ws,
        Body::Registered(Registered {
            device_id: "12345678900".into(),
        }),
    )
    .await;
    wait_status(&h, |s| *s == Status::Offline(OfflineReason::Disconnected)).await;
    assert_eq!(ids.device_id(), None);
}

#[tokio::test]
async fn unknown_device_registers_again() {
    let (url, mut conns) = fake_server().await;
    let ids = Arc::new(MemIds::default());
    ids.set_device_id(Some("12345678903".into())).unwrap();
    let (h, mut rx, _key) = spawn_fake_client(&url, ids.clone());

    let mut ws = accept(&mut conns).await;
    assert!(matches!(greet(&mut ws, now_s()).await, Body::Login(_)));
    put(
        &mut ws,
        Body::Error(ErrorMsg {
            code: ErrorCode::DeviceUnknown.into(),
            ..Default::default()
        }),
    )
    .await;

    // Reconnects straight away and registers with the same key.
    let mut ws = accept(&mut conns).await;
    assert!(matches!(greet(&mut ws, now_s()).await, Body::Register(_)));
    put(
        &mut ws,
        Body::Registered(Registered {
            device_id: "20000000008".into(),
        }),
    )
    .await;
    assert_eq!(online(&h).await, "20000000008");
    assert_eq!(
        next_event(&mut rx).await,
        SignalEvent::DeviceIdAssigned {
            previous: Some("12345678903".into()),
            device_id: "20000000008".into()
        }
    );
    assert_eq!(ids.device_id().as_deref(), Some("20000000008"));
}

async fn log_in(ws: &mut ServerWs, heartbeat_interval_s: u32) {
    let Body::Login(l) = greet(ws, now_s()).await else {
        panic!("expected Login");
    };
    put(
        ws,
        Body::LoggedIn(LoggedIn {
            device_id: l.device_id,
            heartbeat_interval_s,
            session_ttl_s: 3 * heartbeat_interval_s,
        }),
    )
    .await;
}

fn known_ids() -> Arc<MemIds> {
    let ids = Arc::new(MemIds::default());
    ids.set_device_id(Some("12345678903".into())).unwrap();
    ids
}

#[tokio::test]
async fn heartbeats_and_reconnect_when_unacknowledged() {
    let (url, mut conns) = fake_server().await;
    let (h, _rx, _key) = spawn_fake_client(&url, known_ids());
    let mut ws = accept(&mut conns).await;
    log_in(&mut ws, 1).await;
    online(&h).await;
    // Acknowledged heartbeats keep the connection.
    for _ in 0..3 {
        assert!(matches!(take(&mut ws).await, Some(Body::Heartbeat(_))));
        put(
            &mut ws,
            Body::HeartbeatAck(HeartbeatAck {
                server_time_s: now_s(),
            }),
        )
        .await;
    }
    // Then the server goes silent: the client gives up and reconnects.
    let start = std::time::Instant::now();
    let mut again = accept(&mut conns).await;
    assert!(start.elapsed() < Duration::from_secs(6));
    log_in(&mut again, 30).await;
    online(&h).await;
}

#[tokio::test]
async fn revoked_device_stops_reconnecting() {
    let (url, mut conns) = fake_server().await;
    let (h, _rx, _key) = spawn_fake_client(&url, known_ids());
    let mut ws = accept(&mut conns).await;
    greet(&mut ws, now_s()).await;
    put(
        &mut ws,
        Body::Error(ErrorMsg {
            code: ErrorCode::DeviceRevoked.into(),
            ..Default::default()
        }),
    )
    .await;
    wait_status(&h, |s| *s == Status::Offline(OfflineReason::Revoked)).await;
    assert!(
        tokio::time::timeout(Duration::from_secs(3), conns.recv())
            .await
            .is_err(),
        "no new connection after revocation"
    );
}

#[tokio::test]
async fn upgrade_required_is_reported() {
    let (url, mut conns) = fake_server().await;
    let (h, _rx, _key) = spawn_fake_client(&url, known_ids());
    let mut ws = accept(&mut conns).await;
    put(
        &mut ws,
        Body::Error(ErrorMsg {
            code: ErrorCode::UpgradeRequired.into(),
            ..Default::default()
        }),
    )
    .await;
    wait_status(&h, |s| {
        *s == Status::Offline(OfflineReason::UpgradeRequired)
    })
    .await;
}

#[tokio::test]
async fn text_frames_end_the_connection() {
    let (url, mut conns) = fake_server().await;
    let (h, _rx, _key) = spawn_fake_client(&url, known_ids());
    let mut ws = accept(&mut conns).await;
    log_in(&mut ws, 30).await;
    online(&h).await;
    ws.send(Message::Text("hello".into())).await.unwrap();
    wait_status(&h, |s| *s == Status::Offline(OfflineReason::Disconnected)).await;
    let mut again = accept(&mut conns).await;
    log_in(&mut again, 30).await;
    online(&h).await;
}

#[tokio::test]
async fn clock_skew_is_reported() {
    let (url, mut conns) = fake_server().await;
    let (_h, mut rx, _key) = spawn_fake_client(&url, known_ids());
    let mut ws = accept(&mut conns).await;
    greet(&mut ws, now_s() - 3600).await;
    match next_event(&mut rx).await {
        SignalEvent::ClockSkew { seconds } => assert!((3590..=3610).contains(&seconds)),
        other => panic!("expected ClockSkew, got {other:?}"),
    }
}

#[tokio::test]
async fn routes_messages_and_session_errors() {
    let (url, mut conns) = fake_server().await;
    let (h, mut rx, _key) = spawn_fake_client(&url, known_ids());
    let mut ws = accept(&mut conns).await;
    log_in(&mut ws, 30).await;
    online(&h).await;
    let env = PeerEnvelope {
        session_id: vec![1; 16],
        from_device_id: "x".into(),
        ..Default::default()
    };
    put(&mut ws, Body::Peer(env.clone())).await;
    assert_eq!(next_event(&mut rx).await, SignalEvent::Envelope(env));
    let err = ErrorMsg {
        code: ErrorCode::PeerOffline.into(),
        session_id: vec![1; 16],
        ..Default::default()
    };
    put(&mut ws, Body::Error(err.clone())).await;
    assert_eq!(next_event(&mut rx).await, SignalEvent::SessionError(err));
    // Outgoing messages go out while online.
    h.send(Body::Peer(PeerEnvelope::default())).unwrap();
    assert!(matches!(take(&mut ws).await, Some(Body::Peer(_))));
}

// ---------------------------------------------------------------------------
// Agent loop
// ---------------------------------------------------------------------------

/// A controller (registered device) sends a `ConnectRequest` to the agent,
/// which is not serving sessions yet and must refuse it.
#[tokio::test]
async fn agent_refuses_connection_requests_for_now() {
    let url = real_server().await;
    let ids = Arc::new(MemIds::default());
    let agent_key = Arc::new(IdentityKey::generate().unwrap());
    tokio::spawn(crate::run::serve(
        client_config(std::slice::from_ref(&url)),
        agent_key,
        ids.clone(),
        std::future::pending(),
    ));
    let agent_id = tokio::time::timeout(WAIT, async {
        loop {
            if let Some(id) = ids.device_id() {
                return id;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // The controller side, as a second signaling client.
    let (tx, mut rx) = mpsc::channel(16);
    let (ctl, _task) = spawn(
        client_config(&[url]),
        Arc::new(IdentityKey::generate().unwrap()),
        Arc::new(MemIds::default()),
        tx,
    );
    online(&ctl).await;
    let _ = next_event(&mut rx).await; // DeviceIdAssigned
    let req = ConnectRequest {
        target_device_id: agent_id.clone(),
        controller_pk: vec![9; 32],
        version: Some(version_info()),
        ..Default::default()
    };
    ctl.send(Body::Peer(PeerEnvelope {
        session_id: vec![5; 16],
        to_device_id: agent_id.clone(),
        body: Some(peer_envelope::Body::ConnectRequest(req.encode_to_vec())),
        ..Default::default()
    }))
    .unwrap();
    match next_event(&mut rx).await {
        SignalEvent::Envelope(env) => {
            assert_eq!(env.from_device_id, agent_id);
            assert_eq!(env.session_id, vec![5; 16]);
            let Some(peer_envelope::Body::ConnectReject(r)) = env.body else {
                panic!("expected ConnectReject, got {env:?}");
            };
            assert_eq!(r.code(), ErrorCode::AuthMethodUnavailable);
        }
        other => panic!("expected an envelope, got {other:?}"),
    }
}
