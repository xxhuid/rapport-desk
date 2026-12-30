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
    ClientHello, Error as ErrorMsg, ErrorCode, HeartbeatAck, LoggedIn, PeerEnvelope, Register,
    Registered, Sealed, ServerHello, SignalMessage, peer_envelope, signal_message::Body,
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
    ClientConfig, DeviceIdStore, InviteSource, NoInvite, OfflineReason, SendError, SignalEvent,
    SignalHandle, Status, Timing, spawn,
};

pub(crate) const WAIT: Duration = Duration::from_secs(10);

#[derive(Default)]
pub(crate) struct MemIds(Mutex<Option<String>>);

impl DeviceIdStore for MemIds {
    fn device_id(&self) -> Option<String> {
        self.0.lock().unwrap().clone()
    }
    fn set_device_id(&self, id: Option<String>) -> std::io::Result<()> {
        *self.0.lock().unwrap() = id;
        Ok(())
    }
}

pub(crate) fn client_config(urls: &[String]) -> ClientConfig {
    ClientConfig {
        endpoints: urls.iter().map(|u| url::parse(u).unwrap()).collect(),
        version: version_info(),
        locale: "en".into(),
        timing: Timing {
            connect: Duration::from_secs(2),
            handshake: Duration::from_secs(2),
            stable_after: Duration::from_secs(60),
            upgrade_retry: Duration::from_secs(3600),
            invite_poll: Duration::from_millis(50),
            ..Timing::default()
        },
        invite: Arc::new(NoInvite),
    }
}

pub(crate) async fn real_server() -> String {
    let file: FileConfig = toml::from_str(
        r#"
        database = ":memory:"
        server_id = "test"
        min_client_version = "0.2.0"
        registration = "open"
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

pub(crate) async fn online(h: &SignalHandle) -> String {
    match wait_status(h, |s| matches!(s, Status::Online { .. })).await {
        Status::Online { device_id } => device_id,
        _ => unreachable!(),
    }
}

pub(crate) async fn next_event(rx: &mut mpsc::Receiver<SignalEvent>) -> SignalEvent {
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

async fn ack(ws: &mut ServerWs) {
    let ack = HeartbeatAck {
        server_time_s: now_s(),
    };
    put(ws, Body::HeartbeatAck(ack)).await;
}

/// A client that checks its connection quickly, online at a server whose
/// ordinary heartbeats are 30 s apart.
async fn probing_client() -> (
    SignalHandle,
    mpsc::Receiver<SignalEvent>,
    mpsc::Receiver<ServerWs>,
    ServerWs,
) {
    let (url, mut conns) = fake_server().await;
    let mut cfg = client_config(&[url]);
    cfg.timing.quiet_before_probe = Duration::from_millis(500);
    cfg.timing.probe_answer = Duration::from_secs(1);
    let key = Arc::new(IdentityKey::generate().unwrap());
    let (tx, rx) = mpsc::channel(16);
    let (h, _task) = spawn(cfg, key, known_ids(), tx);
    let mut ws = accept(&mut conns).await;
    log_in(&mut ws, 30).await;
    online(&h).await;
    (h, rx, conns, ws)
}

/// Field test 2026-12-13, 15:01 (recovery design §12.4): a session broke
/// together with signaling, which was noticed 16 s later.
#[tokio::test]
async fn an_unanswered_check_reconnects_and_an_answered_one_does_not() {
    let (h, _rx, mut conns, mut ws) = probing_client().await;
    h.probe();
    assert!(matches!(take(&mut ws).await, Some(Body::Heartbeat(_))));
    ack(&mut ws).await;
    let again = tokio::time::timeout(Duration::from_millis(1500), conns.recv()).await;
    assert!(again.is_err(), "still connected");
    // Nor any further heartbeat.
    let more = tokio::time::timeout(Duration::from_millis(10), ws.next()).await;
    assert!(more.is_err(), "{more:?}");

    h.probe();
    assert!(matches!(take(&mut ws).await, Some(Body::Heartbeat(_))));
    let mut again = accept(&mut conns).await;
    log_in(&mut again, 30).await;
    online(&h).await;
}

#[tokio::test]
async fn a_session_message_after_a_silence_checks_the_connection() {
    let (h, _rx, mut conns, mut ws) = probing_client().await;
    let peer = || Body::Peer(PeerEnvelope::default());
    // The server was just heard: nothing extra.
    ack(&mut ws).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    h.send(peer()).unwrap();
    assert!(matches!(take(&mut ws).await, Some(Body::Peer(_))));
    tokio::time::sleep(Duration::from_millis(700)).await;
    h.send(peer()).unwrap();
    assert!(matches!(take(&mut ws).await, Some(Body::Peer(_))));
    assert!(matches!(take(&mut ws).await, Some(Body::Heartbeat(_))));
    // Not answered: reconnects.
    accept(&mut conns).await;
}

// ---------------------------------------------------------------------------
// Connecting while a session waits for signaling (recovery design §13.5)
// ---------------------------------------------------------------------------

/// A server that takes TCP connections but answers nothing, like one behind
/// a path that broke. Yields what each client sent until it closed.
async fn silent_server() -> (String, mpsc::Receiver<Vec<u8>>) {
    use tokio::io::AsyncReadExt;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel(8);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut sent = Vec::new();
                let _ = stream.read_to_end(&mut sent).await;
                let _ = tx.send(sent).await;
            });
        }
    });
    (format!("ws://{addr}/v1/ws"), rx)
}

/// A server that closes every connection at once; reports when each came.
async fn refusing_server() -> (String, mpsc::Receiver<std::time::Instant>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
            if tx.send(std::time::Instant::now()).await.is_err() {
                return;
            }
        }
    });
    (format!("ws://{addr}/v1/ws"), rx)
}

fn spawn_known(cfg: ClientConfig) -> (SignalHandle, mpsc::Receiver<SignalEvent>) {
    let key = Arc::new(IdentityKey::generate().unwrap());
    let (tx, rx) = mpsc::channel(16);
    let (h, _task) = spawn(cfg, key, known_ids(), tx);
    (h, rx)
}

fn sealed() -> Body {
    Body::Peer(PeerEnvelope {
        body: Some(peer_envelope::Body::Sealed(Sealed::default())),
        ..Default::default()
    })
}

#[tokio::test]
async fn in_a_hurry_the_second_address_is_tried_next_to_the_first() {
    let (silent, mut closed) = silent_server().await;
    let (url, mut conns) = fake_server().await;
    let mut cfg = client_config(&[silent, url]);
    cfg.timing.connect = Duration::from_secs(60);
    cfg.timing.second_after = Duration::from_millis(500);
    let start = std::time::Instant::now();
    let (h, _rx) = spawn_known(cfg);
    let _hurry = h.hurry();
    let mut ws = accept(&mut conns).await;
    assert!(start.elapsed() >= Duration::from_millis(500));
    assert!(start.elapsed() < Duration::from_secs(4), "not in parallel");
    log_in(&mut ws, 30).await;
    online(&h).await;
    // The other attempt was given up after its upgrade request: only one
    // connection may log in.
    let sent = tokio::time::timeout(WAIT, closed.recv())
        .await
        .expect("closed in time")
        .unwrap();
    assert!(sent.starts_with(b"GET "), "{sent:?}");
    assert!(sent.ends_with(b"\r\n\r\n"), "{sent:?}");
    // And nobody connects again.
    let again = tokio::time::timeout(Duration::from_millis(1500), conns.recv()).await;
    assert!(again.is_err());
}

#[tokio::test]
async fn without_a_hurry_the_addresses_are_tried_one_after_the_other() {
    let (silent, _closed) = silent_server().await;
    let (url, mut conns) = fake_server().await;
    let mut cfg = client_config(&[silent, url]);
    cfg.timing.connect = Duration::from_secs(2);
    cfg.timing.second_after = Duration::from_millis(100);
    cfg.timing.urgent_connect = Duration::from_millis(100);
    let start = std::time::Instant::now();
    let (_h, _rx) = spawn_known(cfg);
    accept(&mut conns).await;
    assert!(start.elapsed() >= Duration::from_secs(2));
}

/// The network changed: signaling is lost and backs off before the session
/// notices anything. Both a session here and a controller's restart request
/// (also one that cannot be sent) end the wait.
#[tokio::test]
async fn a_session_that_needs_signaling_ends_the_backoff() {
    let run = |by_message: bool| async move {
        let (url, mut tries) = refusing_server().await;
        let mut cfg = client_config(&[url]);
        cfg.timing.urgent_spacing = Duration::from_millis(100);
        cfg.timing.urgent_retry = Duration::from_millis(200);
        let (h, _rx) = spawn_known(cfg);
        // After about 0, 1 and 3 s; the next one is due 3.2 s later or more.
        for _ in 0..3 {
            tokio::time::timeout(WAIT, tries.recv())
                .await
                .expect("a try")
                .unwrap();
        }
        wait_status(&h, |s| *s == Status::Offline(OfflineReason::Disconnected)).await;
        let start = std::time::Instant::now();
        let _hurry = (!by_message).then(|| h.hurry());
        if by_message {
            assert_eq!(h.send(sealed()), Err(SendError::Offline));
        }
        let next = tokio::time::timeout(WAIT, tries.recv())
            .await
            .expect("a try")
            .unwrap();
        assert!(next - start < Duration::from_secs(2), "{:?}", next - start);
    };
    tokio::join!(run(false), run(true));
}

/// The server accepts 60 new connections a minute from one address.
#[tokio::test]
async fn a_hurry_does_not_flood_a_server_that_refuses() {
    let (url, mut tries) = refusing_server().await;
    let mut cfg = client_config(&[url]);
    cfg.timing.urgent_retry = Duration::from_millis(50);
    cfg.timing.urgent_spacing = Duration::from_secs(1);
    let (h, _rx) = spawn_known(cfg);
    let _hurry = h.hurry();
    tokio::time::sleep(Duration::from_millis(3500)).await;
    let mut n = 0;
    while tries.try_recv().is_ok() {
        n += 1;
    }
    assert!((2..=5).contains(&n), "{n} connections in 3.5 s");
}

/// The same when the server lets the client in and hangs up at once.
#[tokio::test]
async fn a_hurry_does_not_flood_a_server_that_hangs_up_after_the_login() {
    let (url, mut conns) = fake_server().await;
    let mut cfg = client_config(&[url]);
    cfg.timing.urgent_retry = Duration::from_millis(50);
    cfg.timing.urgent_spacing = Duration::from_secs(1);
    let (h, _rx) = spawn_known(cfg);
    let _hurry = h.hurry();
    let mut n = 0;
    let _ = tokio::time::timeout(Duration::from_millis(3500), async {
        while let Some(mut ws) = conns.recv().await {
            n += 1;
            log_in(&mut ws, 30).await;
        }
    })
    .await;
    assert!((2..=5).contains(&n), "{n} connections in 3.5 s");
}

fn hurried(url: String) -> ClientConfig {
    let mut cfg = client_config(&[url]);
    cfg.timing.connect = WAIT;
    cfg.timing.handshake = WAIT;
    cfg.timing.urgent_connect = Duration::from_secs(2);
    cfg.timing.urgent_retry = Duration::from_millis(50);
    cfg.timing.urgent_spacing = Duration::from_millis(50);
    cfg
}

async fn refuse_with(ws: &mut ServerWs, code: ErrorCode) {
    let e = ErrorMsg {
        code: code.into(),
        ..Default::default()
    };
    put(ws, Body::Error(e)).await;
}

async fn stays_away(conns: &mut mpsc::Receiver<ServerWs>) {
    let again = tokio::time::timeout(Duration::from_millis(2500), conns.recv()).await;
    assert!(again.is_err(), "connected again");
}

/// Review of PR #82: a login given up after 4 s may reach the server after
/// the next one, which it then replaces.
#[tokio::test]
async fn being_replaced_by_an_own_late_login_is_an_ordinary_disconnect_once() {
    let (url, mut conns) = fake_server().await;
    let (h, _rx) = spawn_known(hurried(url));
    let _hurry = h.hurry();
    let mut late = accept(&mut conns).await;
    assert!(matches!(greet(&mut late, now_s()).await, Body::Login(_)));
    // Not answered in time: the client connects again.
    let mut ws = accept(&mut conns).await;
    log_in(&mut ws, 30).await;
    online(&h).await;
    refuse_with(&mut ws, ErrorCode::ReplacedByNewLogin).await;
    let start = std::time::Instant::now();
    let mut ws = accept(&mut conns).await;
    assert!(start.elapsed() < Duration::from_secs(3));
    log_in(&mut ws, 30).await;
    online(&h).await;
    // The next time it is another computer: do not fight over the login,
    // however urgent it is.
    refuse_with(&mut ws, ErrorCode::ReplacedByNewLogin).await;
    stays_away(&mut conns).await;
}

#[tokio::test]
async fn a_hurry_does_not_shorten_the_wait_after_a_refusal() {
    let run = |code: ErrorCode| async move {
        let (url, mut conns) = fake_server().await;
        let (h, _rx) = spawn_known(hurried(url));
        let _hurry = h.hurry();
        let mut ws = accept(&mut conns).await;
        greet(&mut ws, now_s()).await;
        refuse_with(&mut ws, code).await;
        stays_away(&mut conns).await;
    };
    tokio::join!(
        run(ErrorCode::UpgradeRequired),
        run(ErrorCode::InviteRequired),
        run(ErrorCode::InviteInvalid),
        run(ErrorCode::DeviceRevoked),
    );
}

#[tokio::test]
async fn a_hurry_does_not_shorten_the_wait_after_a_second_unknown_device() {
    let (url, mut conns) = fake_server().await;
    let (h, _rx) = spawn_known(hurried(url));
    let _hurry = h.hurry();
    let mut ws = accept(&mut conns).await;
    assert!(matches!(greet(&mut ws, now_s()).await, Body::Login(_)));
    refuse_with(&mut ws, ErrorCode::DeviceUnknown).await;
    let mut ws = accept(&mut conns).await;
    assert!(matches!(greet(&mut ws, now_s()).await, Body::Register(_)));
    let start = std::time::Instant::now();
    refuse_with(&mut ws, ErrorCode::DeviceUnknown).await;
    accept(&mut conns).await;
    assert!(start.elapsed() >= Duration::from_millis(700));
}

/// The server accepts only a few registrations an hour from one address.
#[tokio::test]
async fn a_registration_gets_its_time_even_in_a_hurry() {
    let (url, mut conns) = fake_server().await;
    let key = Arc::new(IdentityKey::generate().unwrap());
    let (tx, _rx) = mpsc::channel(16);
    let (h, _task) = spawn(hurried(url), key, Arc::new(MemIds::default()), tx);
    let _hurry = h.hurry();
    let mut ws = accept(&mut conns).await;
    assert!(matches!(greet(&mut ws, now_s()).await, Body::Register(_)));
    tokio::time::sleep(Duration::from_secs(3)).await;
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

/// An invite source the test can change while the client runs.
#[derive(Debug, Default)]
struct TestInvite {
    code: Mutex<Option<rapport_protocol::invite::InviteCode>>,
    used: Mutex<u32>,
    rejected: Mutex<Vec<String>>,
}

impl TestInvite {
    fn set(&self, code: &str) {
        *self.code.lock().unwrap() = rapport_protocol::invite::InviteCode::parse(code);
    }
}

impl InviteSource for TestInvite {
    fn invite_code(&self) -> Option<rapport_protocol::invite::InviteCode> {
        self.code.lock().unwrap().clone()
    }
    fn used(&self, _: &rapport_protocol::invite::InviteCode) {
        *self.used.lock().unwrap() += 1;
        *self.code.lock().unwrap() = None;
    }
    fn rejected(&self, code: &rapport_protocol::invite::InviteCode) {
        self.rejected.lock().unwrap().push(code.as_str().to_owned());
    }
}

fn spawn_invite_client(
    url: &str,
    ids: Arc<MemIds>,
    invite: Arc<TestInvite>,
) -> (SignalHandle, mpsc::Receiver<SignalEvent>) {
    let key = Arc::new(IdentityKey::generate().unwrap());
    let (tx, rx) = mpsc::channel(16);
    let mut cfg = client_config(&[url.to_owned()]);
    cfg.invite = invite;
    let (h, _task) = spawn(cfg, key, ids, tx);
    (h, rx)
}

fn refuse(code: ErrorCode) -> Body {
    Body::Error(ErrorMsg {
        code: code.into(),
        ..Default::default()
    })
}

#[tokio::test]
async fn registration_sends_the_invite_code_and_uses_it_up() {
    let (url, mut conns) = fake_server().await;
    let invite = Arc::new(TestInvite::default());
    invite.set("abcd-efgh-2345-6789");
    let (h, _rx) = spawn_invite_client(&url, Arc::new(MemIds::default()), invite.clone());
    let mut ws = accept(&mut conns).await;
    let Body::Register(r) = greet(&mut ws, now_s()).await else {
        panic!("expected Register");
    };
    assert_eq!(r.invite_code, "ABCDEFGH23456789");
    put(
        &mut ws,
        Body::Registered(Registered {
            device_id: "12345678903".into(),
        }),
    )
    .await;
    online(&h).await;
    assert_eq!(*invite.used.lock().unwrap(), 1);
}

#[tokio::test]
async fn login_does_not_send_or_use_the_invite_code() {
    let (url, mut conns) = fake_server().await;
    let invite = Arc::new(TestInvite::default());
    invite.set("abcd-efgh-2345-6789");
    let (h, _rx) = spawn_invite_client(&url, known_ids(), invite.clone());
    let mut ws = accept(&mut conns).await;
    log_in(&mut ws, 30).await;
    online(&h).await;
    assert_eq!(*invite.used.lock().unwrap(), 0);
    assert!(invite.invite_code().is_some());
}

#[tokio::test]
async fn invite_required_waits_for_a_code_then_registers() {
    let (url, mut conns) = fake_server().await;
    let invite = Arc::new(TestInvite::default());
    let (h, _rx) = spawn_invite_client(&url, Arc::new(MemIds::default()), invite.clone());
    let mut ws = accept(&mut conns).await;
    let Body::Register(r) = greet(&mut ws, now_s()).await else {
        panic!("expected Register");
    };
    assert!(r.invite_code.is_empty());
    put(&mut ws, refuse(ErrorCode::InviteRequired)).await;
    wait_status(&h, |s| *s == Status::Offline(OfflineReason::InviteRequired)).await;
    // No automatic retry without a code (the next one is an hour away).
    assert!(
        tokio::time::timeout(Duration::from_millis(500), conns.recv())
            .await
            .is_err(),
        "no reconnect without an invite code"
    );
    // A code appears (agent.toml edited): registers soon.
    invite.set("2345-6789-ABCD-EFGH");
    let mut ws = accept(&mut conns).await;
    let Body::Register(r) = greet(&mut ws, now_s()).await else {
        panic!("expected Register");
    };
    assert_eq!(r.invite_code, "23456789ABCDEFGH");
    put(&mut ws, refuse(ErrorCode::InviteInvalid)).await;
    wait_status(&h, |s| *s == Status::Offline(OfflineReason::InviteInvalid)).await;
    assert_eq!(
        *invite.rejected.lock().unwrap(),
        vec!["23456789ABCDEFGH".to_owned()]
    );
    // The same refused code is not sent again straight away.
    assert!(
        tokio::time::timeout(Duration::from_millis(500), conns.recv())
            .await
            .is_err(),
        "no retry with the refused code"
    );
    invite.set("3456-789A-BCDE-FGHJ");
    let mut ws = accept(&mut conns).await;
    assert!(matches!(greet(&mut ws, now_s()).await, Body::Register(_)));
    put(
        &mut ws,
        Body::Registered(Registered {
            device_id: "12345678903".into(),
        }),
    )
    .await;
    online(&h).await;
    assert_eq!(*invite.used.lock().unwrap(), 1);
}

#[tokio::test]
async fn unknown_device_without_a_code_stops_at_invite_required() {
    let (url, mut conns) = fake_server().await;
    let invite = Arc::new(TestInvite::default());
    let (h, _rx) = spawn_invite_client(&url, known_ids(), invite);
    let mut ws = accept(&mut conns).await;
    assert!(matches!(greet(&mut ws, now_s()).await, Body::Login(_)));
    put(&mut ws, refuse(ErrorCode::DeviceUnknown)).await;
    let mut ws = accept(&mut conns).await;
    assert!(matches!(greet(&mut ws, now_s()).await, Body::Register(_)));
    put(&mut ws, refuse(ErrorCode::InviteRequired)).await;
    wait_status(&h, |s| *s == Status::Offline(OfflineReason::InviteRequired)).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(500), conns.recv())
            .await
            .is_err(),
        "the re-registration path does not retry either"
    );
}
