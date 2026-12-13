//! The agent's IPC (`docs/stage2-ipc-design.md` §7.1, §7.2): one
//! connection task against a scripted hub, and end to end through the
//! agent's main loop, the real signaling server and a second agent.

use std::sync::Arc;
use std::time::Duration;

use rapport_crypto::{IdentityKey, SessionId};
use rapport_ipc::frame::{read_frame, write_frame};
use rapport_ipc::{IPC_VERSION, IpcClient, IpcError};
use rapport_keystore::{MemoryStore, SecretStore};
use rapport_protocol::PROTOCOL_MAJOR;
use rapport_protocol::v1::{
    AgentStatus, CloseLocalSession, EndSession, ErrorCode, GetStatus, IpcHello, IpcMessage, IpcOk,
    IpcTier, OpenLocalSession, PeerEnvelope, SessionDescription, SignalState, WatchStatus,
    ipc_message::Body, peer_envelope, sealed_payload,
};
use rapport_session::establish::ControllerEstablish;
use rapport_transport::{Peer, Role, TransportConfig};
use tokio::io::DuplexStream;
use tokio::sync::{mpsc, oneshot, watch};

use super::{Accepted, ToHub, conn};
use crate::router::LocalId;
use crate::run::version_info;
use crate::session_tests::{Agent, PASSWORD};
use crate::sessions::hooks::LogAudit;
use crate::sessions::incoming::SessionOptions;
use crate::sessions::limits::AuthLimits;
use crate::sessions::manager::{Deps, MAX_LOCAL_PER_OWNER};
use crate::tests::{MemIds, WAIT, client_config};

fn hello(id: u64, version: u32) -> IpcMessage {
    IpcMessage {
        request_id: id,
        body: Some(Body::Hello(IpcHello {
            ipc_version: version,
            client: Some(version_info()),
        })),
    }
}

async fn read(s: &mut DuplexStream) -> Option<IpcMessage> {
    tokio::time::timeout(WAIT, read_frame(s))
        .await
        .expect("no frame in time")
        .unwrap()
}

/// A connection task with a scripted hub.
struct OneConn {
    client: DuplexStream,
    hub: mpsc::Receiver<ToHub>,
    status: watch::Sender<AgentStatus>,
    task: tokio::task::JoinHandle<()>,
}

fn one_conn(tier: IpcTier) -> OneConn {
    one_conn_with(tier, None)
}

fn one_conn_with(tier: IpcTier, settings: Option<Arc<crate::settings::Settings>>) -> OneConn {
    let (client, server) = tokio::io::duplex(1 << 20);
    let (hub_tx, hub) = mpsc::channel(16);
    let (status, status_rx) = watch::channel(AgentStatus::default());
    let task = tokio::spawn(conn::serve(
        Box::new(server),
        conn::ConnContext {
            tier,
            elevated: false,
            id: LocalId(7),
            hub: hub_tx,
            status: status_rx,
            version: version_info(),
            settings,
        },
    ));
    OneConn {
        client,
        hub,
        status,
        task,
    }
}

#[tokio::test]
async fn handshake_failures_close_the_connection() {
    // Wrong version: an error, then closed; the hub never hears of it.
    let mut c = one_conn(IpcTier::Normal);
    write_frame(&mut c.client, &hello(1, IPC_VERSION + 1))
        .await
        .unwrap();
    let reply = read(&mut c.client).await.unwrap();
    assert!(
        matches!(reply.body, Some(Body::Error(e)) if e.code() == ErrorCode::ProtocolUnsupported)
    );
    assert!(read(&mut c.client).await.is_none());
    c.task.await.unwrap();
    assert!(c.hub.recv().await.is_none());

    // Something else first.
    let mut c = one_conn(IpcTier::Normal);
    write_frame(
        &mut c.client,
        &IpcMessage {
            request_id: 1,
            body: Some(Body::GetStatus(GetStatus {})),
        },
    )
    .await
    .unwrap();
    assert!(read(&mut c.client).await.is_none());

    // Garbage.
    let mut c = one_conn(IpcTier::Normal);
    tokio::io::AsyncWriteExt::write_all(&mut c.client, &[3, 0, 0, 0, 0xff, 0xff, 0xff])
        .await
        .unwrap();
    assert!(read(&mut c.client).await.is_none());
}

#[tokio::test(start_paused = true)]
async fn a_client_that_never_says_hello_is_dropped() {
    let mut c = one_conn(IpcTier::Normal);
    c.task.await.unwrap();
    assert!(read_frame(&mut c.client).await.unwrap().is_none());
}

#[tokio::test]
async fn status_watch_forwarding_and_hub_disconnect() {
    let mut c = one_conn(IpcTier::LocalConfirm);
    write_frame(&mut c.client, &hello(1, IPC_VERSION))
        .await
        .unwrap();
    let w = read(&mut c.client).await.unwrap();
    let Some(Body::Welcome(w)) = w.body else {
        panic!("no welcome")
    };
    assert_eq!(w.tier(), IpcTier::LocalConfirm);
    let Some(ToHub::Open { id, out }) = c.hub.recv().await else {
        panic!("not registered")
    };
    assert_eq!(id, LocalId(7));

    // Status is answered by the connection itself.
    c.status.send_replace(AgentStatus {
        device_id: "12345678903".into(),
        ..Default::default()
    });
    let get = |id| IpcMessage {
        request_id: id,
        body: Some(Body::GetStatus(GetStatus {})),
    };
    write_frame(&mut c.client, &get(2)).await.unwrap();
    let r = read(&mut c.client).await.unwrap();
    assert_eq!(r.request_id, 2);
    assert!(matches!(r.body, Some(Body::Status(s)) if s.device_id == "12345678903"));

    // Watching: changes arrive as events.
    write_frame(
        &mut c.client,
        &IpcMessage {
            request_id: 3,
            body: Some(Body::WatchStatus(WatchStatus { on: true })),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read(&mut c.client).await.unwrap().body,
        Some(Body::Ok(_))
    ));
    c.status.send_replace(AgentStatus {
        signal: SignalState::Online.into(),
        ..Default::default()
    });
    let ev = read(&mut c.client).await.unwrap();
    assert_eq!(ev.request_id, 0);
    assert!(matches!(ev.body, Some(Body::Status(s)) if s.signal() == SignalState::Online));

    // Requests that need the session table go to the hub; its replies and
    // events come back in order.
    let end = Body::EndSession(EndSession {
        session_id: vec![9; 16],
    });
    write_frame(
        &mut c.client,
        &IpcMessage {
            request_id: 4,
            body: Some(end.clone()),
        },
    )
    .await
    .unwrap();
    let Some(ToHub::Request {
        id: LocalId(7),
        request_id: 4,
        body,
    }) = c.hub.recv().await
    else {
        panic!("not forwarded")
    };
    assert_eq!(*body, end);
    out.send(IpcMessage {
        request_id: 4,
        body: Some(Body::Ok(IpcOk {})),
    })
    .await
    .unwrap();
    assert_eq!(read(&mut c.client).await.unwrap().request_id, 4);

    // The hub dropping its sender ends the connection.
    drop(out);
    assert!(read(&mut c.client).await.is_none());
    assert!(matches!(
        c.hub.recv().await,
        Some(ToHub::Closed(LocalId(7)))
    ));
}

/// The agent's main loop with IPC fed from memory; `connect` makes a
/// client connection of the given tier.
pub(crate) struct LocalAgent {
    pub(crate) id: String,
    conns: mpsc::Sender<Accepted>,
    _stop: oneshot::Sender<()>,
}

impl LocalAgent {
    pub(crate) async fn start(url: &str) -> Self {
        let key = Arc::new(IdentityKey::generate().unwrap());
        let deps = Deps {
            key: key.clone(),
            store: Arc::new(MemoryStore::default()) as Arc<dyn SecretStore>,
            version: version_info(),
            host: None,
            controllers: Arc::new(crate::controllers::ControllerList::memory(key.clone())),
            recent: Arc::new(crate::controllers::RecentControllers::memory()),
            limiter: Arc::new(AuthLimits::memory()),
            audit: Arc::new(LogAudit),
            options: SessionOptions::default(),
        };
        let ids = Arc::new(MemIds::default());
        let (conns, accepted) = mpsc::channel(4);
        let (stop, stopped) = oneshot::channel::<()>();
        tokio::spawn(crate::run::serve(
            client_config(&[url.to_owned()]),
            key,
            ids.clone(),
            deps,
            None,
            (Ok(accepted), None),
            async {
                let _ = stopped.await;
            },
        ));
        let id = tokio::time::timeout(WAIT, async {
            loop {
                if let Some(id) = crate::signal::DeviceIdStore::device_id(&*ids) {
                    return id;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        Self {
            id,
            conns,
            _stop: stop,
        }
    }

    pub(crate) async fn connect(&self, tier: IpcTier) -> (IpcClient, mpsc::Receiver<Body>) {
        let (client, server) = tokio::io::duplex(1 << 20);
        self.conns
            .send(Accepted {
                stream: Box::new(server),
                tier,
                elevated: false,
                peer: "test".into(),
            })
            .await
            .unwrap();
        IpcClient::handshake(client, version_info()).await.unwrap()
    }
}

async fn refused(c: &IpcClient, body: Body) -> ErrorCode {
    match c.request(body).await {
        Err(IpcError::Refused(code)) => code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

async fn open(c: &IpcClient, target: &str) -> Result<Vec<u8>, IpcError> {
    match c
        .request(Body::OpenLocalSession(OpenLocalSession {
            target_device_id: target.into(),
        }))
        .await?
    {
        Body::LocalSessionOpened(o) => Ok(o.session_id),
        other => panic!("unexpected {other:?}"),
    }
}

async fn send(c: &IpcClient, env: PeerEnvelope) -> Result<(), IpcError> {
    match c.request(Body::PeerOut(env)).await? {
        Body::Ok(_) => Ok(()),
        other => panic!("unexpected {other:?}"),
    }
}

async fn peer_in(events: &mut mpsc::Receiver<Body>, sid: &[u8]) -> PeerEnvelope {
    tokio::time::timeout(WAIT, async {
        loop {
            match events.recv().await.expect("connection ended") {
                Body::PeerIn(env) if env.session_id == sid => return env,
                _ => {}
            }
        }
    })
    .await
    .expect("no envelope in time")
}

fn envelope(sid: &[u8], to: &str, body: peer_envelope::Body) -> PeerEnvelope {
    PeerEnvelope {
        session_id: sid.to_vec(),
        to_device_id: to.to_owned(),
        body: Some(body),
        ..Default::default()
    }
}

/// Design §7.2: the controller on B talks to agent A only through B's IPC,
/// authenticates with OPAQUE and gets A's sealed answer.
#[tokio::test]
async fn a_local_controller_authenticates_through_the_ipc() {
    let (a, url) = Agent::start(true).await;
    let b = LocalAgent::start(&url).await;
    let (client, mut events) = b.connect(IpcTier::LocalConfirm).await;

    let Body::Status(s) = client.request(Body::GetStatus(GetStatus {})).await.unwrap() else {
        panic!("no status")
    };
    assert_eq!(s.signal(), SignalState::Online);
    assert_eq!(s.device_id, b.id);
    assert!(s.sessions.is_empty());

    let sid = open(&client, &a.id).await.unwrap();
    let controller = IdentityKey::generate().unwrap();
    let (mut est, req) = ControllerEstablish::with_session_id(
        SessionId::from_bytes(&sid).unwrap(),
        &controller.public_key(),
        &a.id,
        version_info(),
    );
    send(
        &client,
        envelope(&sid, &a.id, peer_envelope::Body::ConnectRequest(req)),
    )
    .await
    .unwrap();
    let env = peer_in(&mut events, &sid).await;
    assert_eq!(env.from_device_id, a.id);
    let Some(peer_envelope::Body::ConnectAccept(raw)) = env.body else {
        panic!("expected ConnectAccept, got {:?}", env.body)
    };
    est.on_accept(&raw, Some(&a.pk), PROTOCOL_MAJOR).unwrap();
    let ke1 = est.start_password(PASSWORD).unwrap();
    send(
        &client,
        envelope(&sid, &a.id, peer_envelope::Body::OpaqueKe1(ke1)),
    )
    .await
    .unwrap();
    let Some(peer_envelope::Body::OpaqueKe2(ke2)) = peer_in(&mut events, &sid).await.body else {
        panic!("expected KE2")
    };

    let mut cfg = TransportConfig::new(Role::Controller);
    cfg.udp_addrs = vec!["127.0.0.1:0".into()];
    let (peer, _peer_events) = Peer::new(cfg).await.unwrap();
    let offer = SessionDescription {
        sdp: peer.create_offer().await.unwrap(),
        dtls_fingerprint_sha256: peer.local_fingerprint().await.unwrap().to_vec(),
    };
    let auth = est
        .on_ke2(&ke2, PASSWORD, &controller, None, offer)
        .unwrap();
    let mut out = envelope(&sid, &a.id, peer_envelope::Body::OpaqueKe3(auth.ke3));
    out.piggyback_sealed = auth.sealed;
    send(&client, out).await.unwrap();
    let mut channel = auth.channel;
    let answer = tokio::time::timeout(WAIT, async {
        loop {
            if let Some(peer_envelope::Body::Sealed(s)) = peer_in(&mut events, &sid).await.body
                && let sealed_payload::Body::Answer(a) = channel.open(&s).unwrap()
            {
                return a;
            }
        }
    })
    .await
    .expect("no sealed answer");
    assert_eq!(answer.dtls_fingerprint_sha256.len(), 32);
    let _ = peer.close().await;
}

#[tokio::test]
async fn sessions_belong_to_their_connection() {
    let (a, url) = Agent::start(true).await;
    let b = LocalAgent::start(&url).await;
    let (one, _e1) = b.connect(IpcTier::Normal).await;
    let (two, _e2) = b.connect(IpcTier::Normal).await;

    let sid = open(&one, &a.id).await.unwrap();
    assert_eq!(sid.len(), 16);
    let hangup = |to: &str| {
        envelope(
            &sid,
            to,
            peer_envelope::Body::Hangup(rapport_protocol::v1::Hangup::default()),
        )
    };
    // Another connection cannot send for it or close it.
    assert_eq!(
        refused(&two, Body::PeerOut(hangup(&a.id))).await,
        ErrorCode::SessionUnknown
    );
    assert_eq!(
        refused(
            &two,
            Body::CloseLocalSession(CloseLocalSession {
                session_id: sid.clone()
            })
        )
        .await,
        ErrorCode::SessionUnknown
    );
    // Only to the device it was opened for.
    assert_eq!(
        refused(&one, Body::PeerOut(hangup(&b.id))).await,
        ErrorCode::PermissionDenied
    );
    // Its first message must be its one connection request, well formed
    // and for the same device (IPC security review M1): the signaling
    // server would close the device's connection otherwise.
    assert_eq!(
        refused(&one, Body::PeerOut(hangup(&a.id))).await,
        ErrorCode::UnexpectedMessage
    );
    let request = |target: &str| {
        let key = IdentityKey::generate().unwrap();
        let (_, req) = ControllerEstablish::with_session_id(
            SessionId::from_bytes(&sid).unwrap(),
            &key.public_key(),
            target,
            version_info(),
        );
        envelope(&sid, &a.id, peer_envelope::Body::ConnectRequest(req))
    };
    let garbage = envelope(
        &sid,
        &a.id,
        peer_envelope::Body::ConnectRequest(vec![0xff; 3]),
    );
    assert_eq!(
        refused(&one, Body::PeerOut(garbage)).await,
        ErrorCode::MalformedMessage
    );
    assert_eq!(
        refused(&one, Body::PeerOut(request(&b.id))).await,
        ErrorCode::MalformedMessage
    );
    send(&one, request(&a.id)).await.unwrap();
    assert_eq!(
        refused(&one, Body::PeerOut(request(&a.id))).await,
        ErrorCode::UnexpectedMessage
    );
    send(&one, hangup(&a.id)).await.unwrap();
    // Closed, it is gone.
    one.request(Body::CloseLocalSession(CloseLocalSession {
        session_id: sid.clone(),
    }))
    .await
    .unwrap();
    assert_eq!(
        refused(&one, Body::PeerOut(hangup(&a.id))).await,
        ErrorCode::SessionUnknown
    );

    // At most MAX_LOCAL_PER_OWNER open at once per connection.
    for _ in 0..MAX_LOCAL_PER_OWNER {
        open(&one, &a.id).await.unwrap();
    }
    assert!(matches!(
        open(&one, &a.id).await,
        Err(IpcError::Refused(ErrorCode::RateLimited))
    ));
    // The other connection has its own allowance.
    open(&two, &a.id).await.unwrap();
}

#[tokio::test]
async fn peer_out_has_a_device_wide_limit() {
    let (a, url) = Agent::start(true).await;
    let b = LocalAgent::start(&url).await;
    // Two connections, each below its own limit, share the device's.
    let mut conns = Vec::new();
    for _ in 0..2 {
        let (c, e) = b.connect(IpcTier::Normal).await;
        let sid = open(&c, &a.id).await.unwrap();
        let key = IdentityKey::generate().unwrap();
        let (_, req) = ControllerEstablish::with_session_id(
            SessionId::from_bytes(&sid).unwrap(),
            &key.public_key(),
            &a.id,
            version_info(),
        );
        send(
            &c,
            envelope(&sid, &a.id, peer_envelope::Body::ConnectRequest(req)),
        )
        .await
        .unwrap();
        conns.push((c, e, sid));
    }
    let hangup = |sid: &[u8]| {
        envelope(
            sid,
            &a.id,
            peer_envelope::Body::Hangup(rapport_protocol::v1::Hangup::default()),
        )
    };
    let mut sent = 2;
    let limited = 'outer: loop {
        for (c, _, sid) in &conns {
            match send(c, hangup(sid)).await {
                Ok(()) => sent += 1,
                Err(e) => break 'outer e,
            }
            assert!(sent < 100, "never limited");
        }
    };
    assert!(
        matches!(limited, IpcError::Refused(ErrorCode::RateLimited)),
        "{limited:?}"
    );
    // The burst, plus what refilled meanwhile; far below each connection's.
    let burst = super::PEER_OUT_BURST as usize;
    assert!((burst..burst + 4).contains(&sent), "{sent}");
}

#[tokio::test]
async fn ending_incoming_sessions_needs_the_local_tier() {
    let (_a, url) = Agent::start(true).await;
    let b = LocalAgent::start(&url).await;
    let end = Body::EndSession(EndSession {
        session_id: vec![1; 16],
    });
    let (normal, _e) = b.connect(IpcTier::Normal).await;
    assert_eq!(
        refused(&normal, end.clone()).await,
        ErrorCode::PermissionDenied
    );
    let (local, _e) = b.connect(IpcTier::LocalConfirm).await;
    assert_eq!(refused(&local, end).await, ErrorCode::SessionUnknown);
}

/// Settings requests (design 2.7 §5): answered by the settings service,
/// never the hub; changes need the local tier and reach watchers.
#[tokio::test]
async fn settings_requests_need_the_local_tier_and_changes_are_events() {
    use rapport_protocol::v1::{AuthSettings, GetAuthSettings, SetPassword};
    let dir = tempfile::tempdir().unwrap();
    let store: Arc<dyn SecretStore> = Arc::new(MemoryStore::default());
    let key = IdentityKey::generate().unwrap();
    let settings = Arc::new(crate::settings::Settings::new(
        store,
        key.public_key(),
        Arc::new(MemIds::default()),
        None,
        dir.path().join("settings.toml"),
    ));
    let set = |id| IpcMessage {
        request_id: id,
        body: Some(Body::SetPassword(SetPassword {
            current_password: String::new(),
            new_password: "correct horse battery staple".into(),
        })),
    };
    let get = |id| IpcMessage {
        request_id: id,
        body: Some(Body::GetAuthSettings(GetAuthSettings {})),
    };

    for tier in [IpcTier::Normal, IpcTier::LocalConfirm] {
        let mut c = one_conn_with(tier, Some(settings.clone()));
        write_frame(&mut c.client, &hello(1, IPC_VERSION))
            .await
            .unwrap();
        assert!(matches!(
            read(&mut c.client).await.unwrap().body,
            Some(Body::Welcome(_))
        ));
        // Held: dropping it is the hub dropping the connection.
        let Some(ToHub::Open { out: _out, .. }) = c.hub.recv().await else {
            panic!("not registered")
        };
        write_frame(&mut c.client, &get(2)).await.unwrap();
        let r = read(&mut c.client).await.unwrap();
        assert_eq!(r.request_id, 2);
        let Some(Body::AuthSettings(a)) = r.body else {
            panic!("no settings: {r:?}")
        };
        assert!(!a.client_elevated);

        if tier == IpcTier::Normal {
            assert!(!a.password_set);
            write_frame(&mut c.client, &set(3)).await.unwrap();
            let r = read(&mut c.client).await.unwrap();
            assert!(
                matches!(r.body, Some(Body::Error(ref e)) if e.code() == ErrorCode::PermissionDenied),
                "{r:?}"
            );
            continue;
        }
        write_frame(
            &mut c.client,
            &IpcMessage {
                request_id: 3,
                body: Some(Body::WatchStatus(WatchStatus { on: true })),
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read(&mut c.client).await.unwrap().body,
            Some(Body::Ok(_))
        ));
        write_frame(&mut c.client, &set(4)).await.unwrap();
        // The reply and the change event, in either order.
        let (mut replied, mut announced) = (false, false);
        for _ in 0..2 {
            let m = read(&mut c.client).await.unwrap();
            match (m.request_id, m.body) {
                (4, Some(Body::Ok(_))) => replied = true,
                (
                    0,
                    Some(Body::AuthSettings(AuthSettings {
                        password_set: true, ..
                    })),
                ) => announced = true,
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(replied && announced);
        // None of it went to the hub.
        assert!(c.hub.try_recv().is_err());
    }
}

#[cfg(windows)]
#[tokio::test]
async fn the_pipe_listener_keeps_only_the_expected_program() {
    use rapport_ipc::ExpectedPeer;
    use rapport_ipc::pipe::{connect, current_user_sid, own_session_id};

    let sid = current_user_sid().unwrap();
    let name = |what: &str| format!(r"\\.\pipe\rapport-agent-test-{what}-{}", std::process::id());
    // This test program as the client: accepted, in our own session.
    let me = ExpectedPeer::new(std::env::current_exe().unwrap(), vec![sid.clone()]);
    let mut accepted = super::listen(&name("ok"), own_session_id().unwrap(), Arc::new(me)).unwrap();
    let (_c, _) = connect(&name("ok")).await.unwrap();
    let a = tokio::time::timeout(WAIT, accepted.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a.tier, IpcTier::LocalConfirm);
    assert!(a.peer.contains(&std::process::id().to_string()));

    // The production rule wants rapport-client.exe: this program is refused
    // and its connection closed.
    let mut refused = super::listen(
        &name("no"),
        own_session_id().unwrap(),
        Arc::new(super::clients(&sid).unwrap()),
    )
    .unwrap();
    let (mut c, _) = connect(&name("no")).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(300), refused.recv())
            .await
            .is_err()
    );
    let mut buf = [0u8; 1];
    let n = tokio::io::AsyncReadExt::read(&mut c, &mut buf).await;
    assert!(matches!(n, Ok(0) | Err(_)));
}
