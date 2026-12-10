//! The controller crate end to end (`docs/stage2-client-design.md` §10.2):
//! the real signaling server, a target agent A with a synthetic picture,
//! a local agent B, and `rapport_controller` talking to B over an
//! in-memory IPC connection, exactly as the desktop client will.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rapport_controller::{
    AgentLink, BookStore, ConnectError, ConnectOptions, ConnectParams, Connection, Password,
    SecondFactorCode, Stage, connect,
};
use rapport_crypto::IdentityKey;
use rapport_keystore::MemoryStore;
use rapport_protocol::device_id::DeviceId;
use rapport_protocol::v1::{IpcTier, Permission};
use rapport_session::ControllerSession;
use rapport_transport::{Channel, Event};

use crate::auth_store::tests::code_at;
use crate::ipc::tests::LocalAgent;
use crate::run::version_info;
use crate::session_tests::{Agent, Connected, PASSWORD};
use crate::sessions::hooks::MAX_FAILURES;

/// This computer: its agent B, the link to it, the user's key and book.
struct Local {
    link: AgentLink,
    key: Arc<IdentityKey>,
    book: BookStore,
    _agent: LocalAgent,
}

impl Local {
    async fn start(url: &str) -> Self {
        let agent = LocalAgent::start(url).await;
        let (client, events) = agent.connect(IpcTier::LocalConfirm).await;
        Self {
            link: AgentLink::start(client, events),
            key: Arc::new(IdentityKey::generate().unwrap()),
            book: BookStore::new(Arc::new(MemoryStore::default())),
            _agent: agent,
        }
    }

    async fn connect(
        &self,
        target: &str,
        password: &[u8],
        code: Option<&str>,
        accept_key: Option<[u8; 32]>,
    ) -> (Result<Connection, ConnectError>, Vec<Stage>) {
        let password = Password::new(String::from_utf8(password.to_vec()).unwrap());
        let code = code.map(|c| SecondFactorCode::parse(c).unwrap());
        let mut opts = ConnectOptions::new(version_info());
        opts.udp_addrs = vec!["127.0.0.1:0".into()];
        // The test server's TURN URL does not exist.
        opts.use_relay = false;
        let mut stages = Vec::new();
        let r = connect(
            &self.link,
            &self.key,
            &self.book,
            ConnectParams {
                target: DeviceId::parse(target).unwrap(),
                password: &password,
                second_factor: code.as_ref(),
                accept_key,
            },
            &opts,
            &mut |s| stages.push(s),
        )
        .await;
        (r, stages)
    }
}

/// Hands a connection to the session layer, as the client will, once
/// its channels are open.
async fn session(c: Connection) -> Connected {
    let mut s = Connected {
        sid: c.session.id().as_bytes().to_vec(),
        peer: c.peer,
        events: c.events,
        seen: c.early,
        session: ControllerSession::new(
            Instant::now(),
            vec![Permission::View, Permission::Input],
            0,
        ),
    };
    s.wait(|e| *e == Event::ChannelOpen(Channel::Control)).await;
    s.wait(|e| *e == Event::ChannelOpen(Channel::Input)).await;
    s
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connects_streams_and_pins_the_agent_key() {
    let (agent, url) = Agent::start(true).await;
    let local = Local::start(&url).await;
    assert!(local.book.load().unwrap().pinned(&agent.id).is_none());

    let (c, stages) = local.connect(&agent.id, PASSWORD, None, None).await;
    let c = c.expect("connected");
    assert_eq!(
        stages,
        vec![Stage::Contacting, Stage::Authenticating, Stage::Connecting]
    );
    assert_eq!(c.agent_pk, agent.pk);
    // Pinned only now, from the authenticated key.
    let book = local.book.load().unwrap();
    assert_eq!(book.pinned(&agent.id), Some(agent.pk));
    assert!(!book.get(&agent.id).unwrap().totp);

    let mut s = session(c).await;
    s.start().await;
    s.wait(|e| matches!(e, Event::VideoFrame { .. })).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrong_password_is_found_here() {
    let (agent, url) = Agent::start(true).await;
    let local = Local::start(&url).await;
    let (r, _) = local
        .connect(&agent.id, b"not the password", None, None)
        .await;
    assert_eq!(r.err(), Some(ConnectError::WrongPassword));
    assert!(local.book.load().unwrap().pinned(&agent.id).is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_second_factor_is_inferred_and_single_use() {
    let (agent, url) = Agent::start(true).await;
    let (secret, _recovery) = crate::auth_store::enable_totp(&*agent.store).unwrap();
    let local = Local::start(&url).await;

    let (r, _) = local.connect(&agent.id, PASSWORD, None, None).await;
    assert_eq!(r.err(), Some(ConnectError::SecondFactorNeeded));

    let code = code_at(&secret, now_s());
    let (r, _) = local.connect(&agent.id, PASSWORD, Some(&code), None).await;
    let c = r.expect("connected with the code");
    assert!(local.book.load().unwrap().get(&agent.id).unwrap().totp);
    c.session
        .hang_up(rapport_protocol::v1::ErrorCode::EndedByPeer)
        .await;
    let _ = c.peer.close().await;

    // The same code again (same 30 s step, or the next one already used).
    let (r, _) = local.connect(&agent.id, PASSWORD, Some(&code), None).await;
    assert_eq!(r.err(), Some(ConnectError::SecondFactorRejected));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_key_stops_before_the_password_is_used() {
    let (agent, url) = Agent::start(true).await;
    let local = Local::start(&url).await;
    let other = IdentityKey::generate().unwrap().public_key();
    local
        .book
        .update(|b| b.record_login(&agent.id, &other, false, 1))
        .unwrap();

    // More attempts than the lockout allows: none of them reached KE1, so
    // none counted as a failed login.
    for _ in 0..MAX_FAILURES + 1 {
        let (r, stages) = local.connect(&agent.id, PASSWORD, None, None).await;
        assert_eq!(
            r.err(),
            Some(ConnectError::IdentityChanged {
                old: other.to_bytes(),
                new: agent.pk.to_bytes(),
            })
        );
        assert_eq!(stages, vec![Stage::Contacting]);
    }
    assert_eq!(local.book.load().unwrap().pinned(&agent.id), Some(other));

    // The user accepts the new key: same password, connected, key replaced.
    let (r, _) = local
        .connect(&agent.id, PASSWORD, None, Some(agent.pk.to_bytes()))
        .await;
    r.expect("connected after accepting the new key");
    assert_eq!(local.book.load().unwrap().pinned(&agent.id), Some(agent.pk));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_device_is_offline_and_sessions_do_not_mix() {
    let (agent, url) = Agent::start(true).await;
    let local = Arc::new(Local::start(&url).await);
    // A valid ID nobody has.
    let nobody = DeviceId::from_body("1000000000").unwrap();
    let nobody = nobody.as_str().to_owned();

    let l2 = local.clone();
    let id = agent.id.clone();
    let good = tokio::spawn(async move { l2.connect(&id, PASSWORD, None, None).await.0 });
    let l3 = local.clone();
    let bad = tokio::spawn(async move { l3.connect(&nobody, PASSWORD, None, None).await.0 });
    assert_eq!(bad.await.unwrap().err(), Some(ConnectError::PeerOffline));
    let c = good
        .await
        .unwrap()
        .expect("the other session still connects");
    let mut s = session(c).await;
    s.start().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_without_a_password_says_so() {
    let (agent, url) = Agent::start(false).await;
    let local = Local::start(&url).await;
    let (r, _) = local.connect(&agent.id, PASSWORD, None, None).await;
    assert_eq!(r.err(), Some(ConnectError::NoPassword));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operating_controller_keeps_control() {
    let (agent, url) = Agent::start(true).await;
    let first = Local::start(&url).await;
    let (c, _) = first.connect(&agent.id, PASSWORD, None, None).await;
    let mut s = session(c.expect("first connected")).await;
    s.start().await;
    // Input makes the first session "operating" (protocol §6.9).
    let o = s.session.mouse_move(1, 100, 100);
    s.peer.send(o.channel, &o.data).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let second = Local::start(&url).await;
    let (r, _) = second.connect(&agent.id, PASSWORD, None, None).await;
    assert_eq!(r.err(), Some(ConnectError::InUseByOther));
}
