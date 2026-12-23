//! The controller crate end to end (`docs/stage2-client-design.md` §10.2):
//! the real signaling server, a target agent A with a synthetic picture,
//! a local agent B, and `rapport_controller` talking to B over an
//! in-memory IPC connection, exactly as the desktop client will.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rapport_controller::{
    AgentLink, BookStore, ConnectError, ConnectOptions, ConnectParams, Connection, LocalSession,
    Password, Restarter, SecondFactorCode, Stage, connect,
};
use rapport_crypto::{IdentityKey, PasswordRecord};
use rapport_keystore::MemoryStore;
use rapport_protocol::PROTOCOL_MAJOR;
use rapport_protocol::device_id::DeviceId;
use rapport_protocol::v1::{
    ErrorCode, IceCandidate as SealedCandidate, IpcTier, Permission, SessionDescription,
    peer_envelope, sealed_payload,
};
use rapport_session::ControllerSession;
use rapport_session::establish::{AgentEstablish, AgentProgress, IncomingRequest};
use rapport_transport::{Channel, Event, IceCandidate, Peer, Role, TransportConfig};

use crate::auth_store::tests::code_at;
use crate::ipc::tests::LocalAgent;
use crate::run::version_info;
use crate::session_tests::{Agent, Connected, Controller, PASSWORD};
use crate::sessions::limits::MAX_FAILURES;
use crate::tests::real_server;

/// This computer: its agent B, the link to it, the user's key and book.
struct Local {
    link: AgentLink,
    key: Arc<IdentityKey>,
    book: BookStore,
    connect_timeout: Duration,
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
            connect_timeout: Duration::from_secs(30),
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
        opts.connect_timeout = self.connect_timeout;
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
    use rapport_protocol::audit::{AuthMethod, Event as AuditEvent};
    let (agent, url) = Agent::start(true).await;
    let (secret, recovery) = crate::auth_store::enable_totp(&*agent.store).unwrap();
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

    // A recovery code works once and is recorded as such (review L6).
    let (r, _) = local
        .connect(&agent.id, PASSWORD, Some(recovery[0].as_str()), None)
        .await;
    let c = r.expect("connected with a recovery code");
    let ev = agent
        .audited(|e| matches!(e, AuditEvent::RecoveryCodeUsed { left: 9, .. }))
        .await;
    let methods: Vec<AuthMethod> = ev
        .iter()
        .filter_map(|e| match e {
            AuditEvent::SessionStarted { auth, .. } => Some(*auth),
            _ => None,
        })
        .collect();
    assert_eq!(
        methods,
        vec![AuthMethod::PasswordTotp, AuthMethod::PasswordRecoveryCode]
    );
    let _ = c.peer.close().await;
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

// ---------------------------------------------------------------------------
// A misbehaving agent (design §10.2): real OPAQUE, then a forged answer.
// ---------------------------------------------------------------------------

/// What the fake agent does wrong after authentication.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Evil {
    /// The sealed fingerprint is not the one in the answer's SDP.
    AnswerNotItsSdp,
    /// SDP and sealed fingerprint agree, but name another certificate than
    /// the one DTLS presents.
    CertificateNotSealed,
    /// A second answer after the first.
    TwoAnswers,
    /// More candidates before the answer than C keeps.
    CandidateFlood,
}

struct NotCounted;

impl rapport_session::establish::Attempt for NotCounted {
    fn succeed(self: Box<Self>) {}
}

fn fingerprint_line(sdp: &str) -> &str {
    sdp.lines()
        .find(|l| l.starts_with("a=fingerprint:"))
        .expect("SDP has a fingerprint")
}

async fn add_candidate(peer: &Peer, b: sealed_payload::Body) {
    if let sealed_payload::Body::IceCandidate(c) = b {
        let _ = peer
            .add_remote_candidate(IceCandidate {
                candidate: c.candidate,
                sdp_mid: Some(c.sdp_mid),
                sdp_mline_index: u16::try_from(c.sdp_mline_index).ok(),
            })
            .await;
    }
}

/// Plays agent A for one attempt; returns the hangup reason C sent.
async fn evil_agent(mut a: Controller, kind: Evil) -> ErrorCode {
    let pk = a.key.public_key();
    let record = PasswordRecord::register(PASSWORD, &pk).unwrap();
    let env = a.envelope().await;
    let (sid, from) = (env.session_id.clone(), env.from_device_id.clone());
    let Some(peer_envelope::Body::ConnectRequest(raw)) = env.body else {
        panic!("expected ConnectRequest")
    };
    let req = IncomingRequest::parse(&sid, &raw, PROTOCOL_MAJOR, &a.device_id).unwrap();
    let (mut est, accept) =
        AgentEstablish::accept(Instant::now(), &req, &pk, version_info(), false).unwrap();
    a.send(
        &sid,
        &from,
        peer_envelope::Body::ConnectAccept(accept),
        Vec::new(),
    );
    let Some(peer_envelope::Body::OpaqueKe1(ke1)) = a.envelope().await.body else {
        panic!("expected KE1")
    };
    let ke2 = est
        .on_ke1(Instant::now(), &record, &ke1, Box::new(NotCounted))
        .unwrap();
    a.send(&sid, &from, peer_envelope::Body::OpaqueKe2(ke2), Vec::new());
    let env = a.envelope().await;
    let Some(peer_envelope::Body::OpaqueKe3(ke3)) = env.body else {
        panic!("expected KE3")
    };
    est.on_ke3(Instant::now(), &ke3).unwrap();
    let mut auth = None;
    let mut remote = Vec::new();
    for s in &env.piggyback_sealed {
        match &mut auth {
            None => {
                if let AgentProgress::Authenticated(x) =
                    est.on_sealed(Instant::now(), now_s(), s, None).unwrap()
                {
                    auth = Some(x);
                }
            }
            Some(x) => remote.push(x.channel.open(s).unwrap()),
        }
    }
    let mut auth = auth.expect("authenticated");

    let mut cfg = TransportConfig::new(Role::Agent);
    cfg.udp_addrs = vec!["127.0.0.1:0".into()];
    let (peer, mut events) = Peer::new(cfg).await.unwrap();
    let answer_sdp = peer.accept_offer(&auth.offer.sdp).await.unwrap();
    let real_fp = peer.local_fingerprint().await.unwrap();
    let answer = |sdp: String, fp: [u8; 32]| {
        sealed_payload::Body::Answer(SessionDescription {
            sdp,
            dtls_fingerprint_sha256: fp.to_vec(),
        })
    };
    let mut out: Vec<sealed_payload::Body> = Vec::new();
    // Kept alive so its certificate stays the claimed one.
    let mut _other = None;
    match kind {
        Evil::AnswerNotItsSdp => out.push(answer(answer_sdp, [7; 32])),
        Evil::CertificateNotSealed => {
            let (other, _) = Peer::new(TransportConfig::new(Role::Controller))
                .await
                .unwrap();
            let other_sdp = other.create_offer().await.unwrap();
            let other_fp = other.local_fingerprint().await.unwrap();
            assert_ne!(other_fp, real_fp);
            let sdp =
                answer_sdp.replace(fingerprint_line(&answer_sdp), fingerprint_line(&other_sdp));
            out.push(answer(sdp, other_fp));
            _other = Some(other);
        }
        Evil::TwoAnswers => {
            out.push(answer(answer_sdp.clone(), real_fp));
            out.push(answer(answer_sdp, real_fp));
        }
        Evil::CandidateFlood => {
            for i in 0..65u16 {
                out.push(sealed_payload::Body::IceCandidate(SealedCandidate {
                    candidate: format!(
                        "candidate:{i} 1 udp 2130706431 127.0.0.1 {} typ host",
                        10_000 + i
                    ),
                    sdp_mid: "0".into(),
                    sdp_mline_index: 0,
                }));
            }
            out.push(answer(answer_sdp, real_fp));
        }
    }
    let mut sealed = out.into_iter().map(|b| auth.channel.seal(b).unwrap());
    let first = sealed.next().unwrap();
    a.send(
        &sid,
        &from,
        peer_envelope::Body::Sealed(first),
        sealed.collect(),
    );
    for b in remote {
        add_candidate(&peer, b).await;
    }
    // Trickle both ways until C hangs up.
    loop {
        tokio::select! {
            env = a.envelope() => match env.body {
                Some(peer_envelope::Body::Hangup(h)) => {
                    let _ = peer.close().await;
                    return h.reason();
                }
                Some(peer_envelope::Body::Sealed(s)) => {
                    for s in std::iter::once(s).chain(env.piggyback_sealed) {
                        let b = auth.channel.open(&s).unwrap();
                        add_candidate(&peer, b).await;
                    }
                }
                other => panic!("unexpected {other:?}"),
            },
            Some(ev) = events.recv() => {
                if let Event::LocalCandidate(c) = ev {
                    let s = auth.channel.seal(sealed_payload::Body::IceCandidate(SealedCandidate {
                        candidate: c.candidate,
                        sdp_mid: c.sdp_mid.unwrap_or_default(),
                        sdp_mline_index: u32::from(c.sdp_mline_index.unwrap_or(0)),
                    })).unwrap();
                    a.send(&sid, &from, peer_envelope::Body::Sealed(s), Vec::new());
                }
            }
        }
    }
}

/// Runs one attempt against a fake agent; returns C's error, what C told
/// the agent, and whether the address book was left alone.
async fn against_evil(kind: Evil) -> (ConnectError, ErrorCode, bool) {
    let url = real_server().await;
    let a = Controller::new(&url).await;
    let id = a.device_id.clone();
    let agent = tokio::spawn(evil_agent(a, kind));
    let mut local = Local::start(&url).await;
    // DTLS with a certificate the SDP does not name stalls silently.
    local.connect_timeout = Duration::from_secs(5);
    let (r, _) = tokio::time::timeout(
        Duration::from_secs(40),
        local.connect(&id, PASSWORD, None, None),
    )
    .await
    .expect("the attempt ends");
    let err = r.expect_err("must not connect");
    let told = tokio::time::timeout(Duration::from_secs(10), agent)
        .await
        .expect("agent told")
        .unwrap();
    let book_empty = local.book.load().unwrap().pinned(&id).is_none();
    (err, told, book_empty)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_whose_fingerprint_is_not_its_sdp_is_refused() {
    let (err, told, book_empty) = against_evil(Evil::AnswerNotItsSdp).await;
    assert!(
        matches!(err, ConnectError::SecurityCheckFailed(_)),
        "{err:?}"
    );
    assert_eq!(told, ErrorCode::FingerprintMismatch);
    assert!(book_empty);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_certificate_other_than_the_sealed_one_never_connects() {
    let (err, told, book_empty) = against_evil(Evil::CertificateNotSealed).await;
    // DTLS itself refuses a certificate the SDP does not name, before the
    // sealed check; either way nothing connects and nothing is pinned.
    assert!(
        matches!(
            err,
            ConnectError::SecurityCheckFailed(_) | ConnectError::ConnectFailed
        ),
        "{err:?}"
    );
    assert!(
        matches!(told, ErrorCode::FingerprintMismatch | ErrorCode::IceFailed),
        "{told:?}"
    );
    assert!(book_empty);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_answer_is_refused() {
    let (err, told, book_empty) = against_evil(Evil::TwoAnswers).await;
    assert_eq!(err, ConnectError::Remote(ErrorCode::UnexpectedMessage));
    assert_eq!(told, ErrorCode::UnexpectedMessage);
    assert!(book_empty);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_of_candidates_before_the_answer_is_refused() {
    let (err, told, book_empty) = against_evil(Evil::CandidateFlood).await;
    assert_eq!(err, ConnectError::Remote(ErrorCode::UnexpectedMessage));
    assert_eq!(told, ErrorCode::UnexpectedMessage);
    assert!(book_empty);
}

/// A connected session and what recovery needs, as the client keeps them.
async fn recoverable(local: &Local, agent: &Agent) -> (Connected, LocalSession, Restarter) {
    let (c, _) = local.connect(&agent.id, PASSWORD, None, None).await;
    let c = c.expect("connected");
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
    s.start().await;
    s.wait(|e| matches!(e, Event::VideoFrame { .. })).await;
    (s, c.session, c.recovery)
}

/// What the client does while recovering: the candidates of the restart,
/// all of them new, go both ways. Until video flows again.
async fn reconnect(s: &mut Connected, signal: &mut LocalSession, recovery: &mut Restarter) {
    let until = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut held = std::mem::take(&mut s.seen).into_iter();
    loop {
        let e = match held.next() {
            Some(e) => e,
            None => tokio::select! {
                e = s.events.recv() => e.expect("peer running"),
                msg = signal.recv() => {
                    let msg = msg.expect("session open");
                    recovery.on_inbound(&s.peer, msg).await.unwrap();
                    continue;
                }
                () = tokio::time::sleep_until(until) => panic!("no video in time"),
            },
        };
        match e {
            Event::LocalCandidate(c) => {
                recovery.on_local_candidate(c, signal).await.unwrap();
            }
            Event::GatheringComplete => {
                recovery.on_gathering_complete(signal).await.unwrap();
            }
            Event::VideoFrame { .. } => return,
            _ => {}
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ice_restart_pauses_the_stream_until_ice_connects_again() {
    // Recovery design §5.2 and §5.3: the controller restarts ICE over
    // sealed signaling; the agent answers with the same certificate.
    let (agent, url) = Agent::start(true).await;
    let local = Local::start(&url).await;
    let (mut s, mut signal, mut recovery) = recoverable(&local, &agent).await;

    s.seen.clear();
    recovery.begin(Instant::now());
    assert!(
        recovery
            .tick(Instant::now(), &s.peer, &mut signal)
            .await
            .unwrap()
    );
    // Not again while the answer is awaited.
    assert!(
        !recovery
            .tick(Instant::now(), &s.peer, &mut signal)
            .await
            .unwrap()
    );
    // The answer (and nothing that ends the session) comes back sealed.
    let msg = tokio::time::timeout(Duration::from_secs(10), signal.recv())
        .await
        .expect("answer in time")
        .expect("session open");
    assert!(
        matches!(&msg, rapport_controller::Inbound::Envelope(e)
            if matches!(e.body, Some(peer_envelope::Body::Sealed(_)))),
        "{msg:?}"
    );
    recovery
        .on_inbound(&s.peer, msg)
        .await
        .expect("answer accepted");

    // The agent paused (design §5.3 step 1): no video, once the frames on
    // their way arrived. The candidates wait until then.
    let quiet = tokio::time::Instant::now() + Duration::from_millis(500);
    let until = quiet + Duration::from_millis(500);
    while let Ok(e) = tokio::time::timeout_at(until, s.events.recv()).await {
        match e.expect("peer running") {
            Event::VideoFrame { .. } => assert!(
                tokio::time::Instant::now() < quiet,
                "video while interrupted"
            ),
            e => s.seen.push(e),
        }
    }
    // It streams again as ICE connects, without a control message (§12.12).
    reconnect(&mut s, &mut signal, &mut recovery).await;
    assert_eq!(recovery.end(), Some(1));
    let ev = agent.audit.events();
    assert!(
        !ev.iter()
            .any(|e| matches!(e, rapport_protocol::audit::Event::SessionEnded { .. })),
        "{ev:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ice_restart_naming_another_certificate_ends_the_session() {
    // Recovery design §5.3 step 3: the fingerprint must be the one the
    // session started with, even in a sealed message.
    let (agent, url) = Agent::start(true).await;
    let local = Local::start(&url).await;
    let (s, mut signal, mut recovery) = recoverable(&local, &agent).await;

    let sdp = s.peer.ice_restart_offer().await.unwrap();
    let sealed = recovery
        .seal_for_tests(sealed_payload::Body::IceRestart(SessionDescription {
            sdp,
            dtls_fingerprint_sha256: vec![7; 32],
        }))
        .unwrap();
    signal
        .send(peer_envelope::Body::Sealed(sealed), Vec::new())
        .await
        .unwrap();
    let ev = agent
        .audited(|e| matches!(e, rapport_protocol::audit::Event::SessionEnded { .. }))
        .await;
    let Some(rapport_protocol::audit::Event::SessionEnded { reason, .. }) = ev
        .iter()
        .find(|e| matches!(e, rapport_protocol::audit::Event::SessionEnded { .. }))
    else {
        unreachable!()
    };
    assert_eq!(
        *reason,
        rapport_protocol::audit::EndReason::FingerprintMismatch
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recovery_survives_a_lost_and_a_forged_signaling_message() {
    // Review of PR #68, finding 1 and 3: once connected, signaling may
    // lose a sealed message (a gap in `seq`), and a forged one is dropped
    // instead of ending the session.
    let (agent, url) = Agent::start(true).await;
    let local = Local::start(&url).await;
    let (mut s, mut signal, mut recovery) = recoverable(&local, &agent).await;

    // Lost on the way: sealed, never delivered.
    let lost = recovery
        .seal_for_tests(sealed_payload::Body::IceEnd(Default::default()))
        .unwrap();
    // Forged: a later seq the agent has not seen, garbage inside.
    let forged = rapport_protocol::v1::Sealed {
        seq: lost.seq + 5,
        ciphertext: vec![0; 64],
    };
    signal
        .send(peer_envelope::Body::Sealed(forged), Vec::new())
        .await
        .unwrap();

    s.seen.clear();
    recovery.begin(Instant::now());
    assert!(
        recovery
            .tick(Instant::now(), &s.peer, &mut signal)
            .await
            .unwrap()
    );
    let msg = tokio::time::timeout(Duration::from_secs(10), signal.recv())
        .await
        .expect("answer in time")
        .expect("session open");
    assert!(
        matches!(&msg, rapport_controller::Inbound::Envelope(e)
            if matches!(e.body, Some(peer_envelope::Body::Sealed(_)))),
        "{msg:?}"
    );
    recovery
        .on_inbound(&s.peer, msg)
        .await
        .expect("answer accepted");

    s.seen.retain(|e| !matches!(e, Event::VideoFrame { .. }));
    // Frames from before the restart: the agent paused as it answered.
    tokio::time::sleep(Duration::from_millis(500)).await;
    while let Ok(e) = s.events.try_recv() {
        if !matches!(e, Event::VideoFrame { .. }) {
            s.seen.push(e);
        }
    }
    reconnect(&mut s, &mut signal, &mut recovery).await;
    let ev = agent.audit.events();
    assert!(
        !ev.iter()
            .any(|e| matches!(e, rapport_protocol::audit::Event::SessionEnded { .. })),
        "{ev:?}"
    );
}
