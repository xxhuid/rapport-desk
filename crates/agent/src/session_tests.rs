//! End to end (`docs/stage2-agent-design.md` §9.2): the real signaling
//! server, the agent's main loop with a synthetic picture source and a
//! recording injector, and a controller driven by
//! `rapport_session::establish` over loopback WebRTC.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rapport_crypto::{IdentityKey, PublicKey};
use rapport_keystore::{MemoryStore, SecretStore};
use rapport_protocol::PROTOCOL_MAJOR;
use rapport_protocol::v1::{
    DisplayInfo, ErrorCode, IceCandidate as SealedCandidate, NoticeKind, PeerEnvelope, Permission,
    Sealed, SessionDescription, peer_envelope, sealed_payload, signal_message::Body,
};
use rapport_session::ControllerSession;
use rapport_session::controller::ControllerEvent;
use rapport_session::establish::{ControllerEstablish, SealedChannel};
use rapport_transport::{Channel, Event, IceCandidate, Peer, Role, TransportConfig};
use tokio::sync::{mpsc, oneshot, watch};

use crate::media::{Control, FrameSource, MediaPipeline, SourceOutput, VideoFrame};
use crate::run::{ShellLink, version_info};
use crate::sessions::hooks::MemoryAudit;
use crate::sessions::host::{Host, InputJob};
use crate::sessions::incoming::SessionOptions;
use crate::sessions::limits::{AuthLimits, MAX_FAILURES};
use crate::sessions::manager::Deps;
use crate::shell::{ShellCommand, View, ViewStatus};
use crate::signal::{SignalEvent, SignalHandle, spawn};
use crate::tests::{MemIds, WAIT, client_config, next_event, online, real_server};
use rapport_protocol::audit::{self, Event as AuditEvent};

pub(crate) const PASSWORD: &[u8] = b"correct horse battery";

/// Fake H.264 access units, one every 10 ms.
struct Frames {
    starts: Arc<AtomicUsize>,
    broken: Arc<AtomicBool>,
}

impl FrameSource for Frames {
    fn run(
        &mut self,
        ctl: &Control,
        out: &mut dyn FnMut(SourceOutput),
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        let mut first = true;
        while !ctl.stopped() {
            if self.broken.load(Ordering::SeqCst) {
                return Err("the test broke the capture".into());
            }
            let keyframe = ctl.take_keyframe() || first;
            first = false;
            let mut f = vec![0, 0, 0, 1, if keyframe { 0x65 } else { 0x41 }];
            f.extend((0..500u32).map(|n| (n as u8) | 1));
            out(SourceOutput::Video(VideoFrame {
                data: Arc::from(f.as_slice()),
                duration: Duration::from_millis(10),
                keyframe,
            }));
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }
}

pub(crate) struct Agent {
    pub(crate) id: String,
    pub(crate) pk: PublicKey,
    pub(crate) store: Arc<MemoryStore>,
    /// What went to the audit log.
    pub(crate) audit: Arc<MemoryAudit>,
    input: std::sync::mpsc::Receiver<InputJob>,
    /// What the injector thread would check before each job.
    gate: crate::sessions::host::InputGate,
    captures: Arc<AtomicUsize>,
    /// Set: the capture fails.
    broken: Arc<AtomicBool>,
    /// Trusted devices and the allow list.
    pub(crate) controllers: Arc<crate::controllers::ControllerList>,
    /// What the tray and the indicator would show, and their commands.
    view: watch::Receiver<View>,
    shell: mpsc::UnboundedSender<ShellCommand>,
    _stop: oneshot::Sender<()>,
}

impl Agent {
    pub(crate) async fn start(password: bool) -> (Self, String) {
        let url = real_server().await;
        let key = Arc::new(IdentityKey::generate().unwrap());
        let store = Arc::new(MemoryStore::default());
        if password {
            crate::auth_store::set_password(&*store, PASSWORD, &key.public_key()).unwrap();
        }
        let audit = Arc::new(MemoryAudit::default());
        let captures = Arc::new(AtomicUsize::new(0));
        let c = captures.clone();
        let broken = Arc::new(AtomicBool::new(false));
        let b = broken.clone();
        let pipeline = MediaPipeline::new(move || {
            Box::new(Frames {
                starts: c.clone(),
                broken: b.clone(),
            })
        });
        let (input_tx, input) = std::sync::mpsc::channel();
        let gate = crate::sessions::host::InputGate::default();
        let host = Host::new(
            pipeline,
            || {
                Ok(vec![DisplayInfo {
                    display_id: 1,
                    name: "test".into(),
                    width: 1920,
                    height: 1080,
                    scale_percent: 100,
                    primary: true,
                    ..Default::default()
                }])
            },
            input_tx,
            gate.clone(),
        );
        let controllers = Arc::new(crate::controllers::ControllerList::memory(key.clone()));
        let deps = Deps {
            key: key.clone(),
            store: store.clone() as Arc<dyn SecretStore>,
            version: version_info(),
            host: Some(Arc::new(host)),
            controllers: controllers.clone(),
            recent: Arc::new(crate::controllers::RecentControllers::memory()),
            limiter: Arc::new(AuthLimits::memory()),
            audit: audit.clone(),
            options: SessionOptions {
                ke1_timeout: Duration::from_millis(500),
                udp_addrs: vec!["127.0.0.1:0".into()],
                // The test server's TURN URL does not exist.
                use_relay: false,
                connect_timeout: Duration::from_secs(10),
                max_kbps: 20_000,
            },
        };
        let pk = key.public_key();
        let ids = Arc::new(MemIds::default());
        let (stop, stopped) = oneshot::channel::<()>();
        let (shell, commands) = mpsc::unbounded_channel();
        let (view_tx, view) = watch::channel(View::default());
        tokio::spawn(crate::run::serve(
            client_config(std::slice::from_ref(&url)),
            key,
            ids.clone(),
            deps,
            Some(ShellLink {
                commands,
                view: view_tx,
            }),
            (Err(rapport_ipc::IpcError::Unsupported), None),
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
        (
            Self {
                id,
                pk,
                store,
                audit,
                input,
                gate,
                captures,
                broken,
                controllers,
                view,
                shell,
                _stop: stop,
            },
            url,
        )
    }

    /// Waits for an audit record matching `pred`; returns all so far.
    pub(crate) async fn audited(&self, pred: impl Fn(&AuditEvent) -> bool) -> Vec<AuditEvent> {
        self.audited_times(1, pred).await
    }

    /// Waits until `n` audit records match `pred`.
    async fn audited_times(&self, n: usize, pred: impl Fn(&AuditEvent) -> bool) -> Vec<AuditEvent> {
        let deadline = Instant::now() + WAIT;
        loop {
            let ev = self.audit.events();
            if ev.iter().filter(|e| pred(e)).count() >= n {
                return ev;
            }
            assert!(
                Instant::now() < deadline,
                "no matching audit record: {ev:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Waits for an injected job matching `pred`.
    async fn injected(&self, pred: impl Fn(&InputJob) -> bool) -> InputJob {
        let deadline = Instant::now() + WAIT;
        loop {
            while let Ok(j) = self.input.try_recv() {
                if pred(&j) {
                    return j;
                }
            }
            assert!(Instant::now() < deadline, "no matching input job");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

/// How a connection attempt ended before streaming.
#[derive(Debug, PartialEq)]
enum Refused {
    /// `ConnectReject` with this code and retry hint.
    Reject(ErrorCode, u32),
    /// `Hangup` over signaling.
    Hangup(ErrorCode),
    /// The controller's own OPAQUE step failed (wrong password).
    WrongPassword,
}

/// A device on the signaling server, driven by hand (here a controller;
/// `controller_tests` also uses it as a misbehaving agent).
pub(crate) struct Controller {
    pub(crate) device_id: String,
    pub(crate) key: Arc<IdentityKey>,
    signal: SignalHandle,
    events: mpsc::Receiver<SignalEvent>,
}

/// A controller that got through: WebRTC up, fingerprint checked.
pub(crate) struct Connected {
    pub(crate) sid: Vec<u8>,
    pub(crate) peer: Arc<Peer>,
    pub(crate) events: mpsc::Receiver<Event>,
    pub(crate) seen: Vec<Event>,
    pub(crate) session: ControllerSession,
}

/// How the test controller logs in.
#[derive(Clone, Copy)]
enum Login<'a> {
    Password(&'a [u8]),
    /// As a trusted device of the agent with this key.
    Device(&'a PublicKey),
}

/// What the test changes about the controller's offer.
#[derive(Clone, Copy, PartialEq)]
enum Offer {
    Honest,
    /// The sealed fingerprint differs from the SDP's.
    WrongFingerprint,
}

impl Controller {
    pub(crate) async fn new(url: &str) -> Self {
        let (tx, mut events) = mpsc::channel(64);
        let key = Arc::new(IdentityKey::generate().unwrap());
        let (signal, _task) = spawn(
            client_config(&[url.to_owned()]),
            key.clone(),
            Arc::new(MemIds::default()),
            tx,
        );
        let device_id = online(&signal).await;
        let _ = next_event(&mut events).await; // DeviceIdAssigned
        Self {
            device_id,
            key,
            signal,
            events,
        }
    }

    pub(crate) fn send(
        &self,
        sid: &[u8],
        to: &str,
        body: peer_envelope::Body,
        piggyback: Vec<Sealed>,
    ) {
        self.signal
            .send(Body::Peer(PeerEnvelope {
                session_id: sid.to_vec(),
                to_device_id: to.to_owned(),
                body: Some(body),
                piggyback_sealed: piggyback,
                ..Default::default()
            }))
            .unwrap();
    }

    /// The next envelope for this controller (TURN credentials skipped).
    pub(crate) async fn envelope(&mut self) -> PeerEnvelope {
        loop {
            match next_event(&mut self.events).await {
                SignalEvent::Envelope(env) => return env,
                SignalEvent::TurnCredentials(_) | SignalEvent::Presence(_) => {}
                other => panic!("unexpected event {other:?}"),
            }
        }
    }

    /// Sends a `ConnectRequest` only; returns its session ID.
    fn request(&self, agent: &str) -> Vec<u8> {
        let (est, req) =
            ControllerEstablish::new(&self.key.public_key(), agent, version_info()).unwrap();
        let sid = est.session_id().as_bytes().to_vec();
        self.send(
            &sid,
            agent,
            peer_envelope::Body::ConnectRequest(req),
            Vec::new(),
        );
        sid
    }

    /// The next envelope for session `sid`.
    async fn envelope_for(&mut self, sid: &[u8]) -> PeerEnvelope {
        loop {
            let env = self.envelope().await;
            if env.session_id == sid {
                return env;
            }
        }
    }

    async fn connect(
        &mut self,
        agent: &str,
        password: &[u8],
        offer_kind: Offer,
    ) -> Result<Connected, Refused> {
        self.connect_as(agent, Login::Password(password), offer_kind)
            .await
    }

    async fn connect_as(
        &mut self,
        agent: &str,
        login: Login<'_>,
        offer_kind: Offer,
    ) -> Result<Connected, Refused> {
        use rapport_protocol::v1::AuthMethod;
        let (mut est, req) = match login {
            Login::Password(_) => {
                ControllerEstablish::new(&self.key.public_key(), agent, version_info()).unwrap()
            }
            Login::Device(_) => ControllerEstablish::with_preferred_auth(
                rapport_crypto::SessionId::random().unwrap(),
                &self.key.public_key(),
                agent,
                version_info(),
                &[AuthMethod::AuthDevice, AuthMethod::AuthOpaque],
            ),
        };
        let sid = est.session_id().as_bytes().to_vec();
        self.send(
            &sid,
            agent,
            peer_envelope::Body::ConnectRequest(req),
            Vec::new(),
        );

        let env = self.envelope().await;
        let raw = match env.body {
            Some(peer_envelope::Body::ConnectAccept(raw)) => raw,
            Some(peer_envelope::Body::ConnectReject(r)) => {
                return Err(Refused::Reject(r.code(), r.retry_after_s));
            }
            other => panic!("expected ConnectAccept, got {other:?}"),
        };
        let password = match login {
            Login::Password(p) => p,
            Login::Device(pin) => {
                est.on_accept(&raw, Some(pin), PROTOCOL_MAJOR).unwrap();
                return self.finish_device(est, sid, agent, offer_kind).await;
            }
        };
        est.on_accept(&raw, None::<&PublicKey>, PROTOCOL_MAJOR)
            .unwrap();
        let ke1 = est.start_password(password).unwrap();
        self.send(&sid, agent, peer_envelope::Body::OpaqueKe1(ke1), Vec::new());
        let env = self.envelope().await;
        let ke2 = match env.body {
            Some(peer_envelope::Body::OpaqueKe2(k)) => k,
            Some(peer_envelope::Body::Hangup(h)) => return Err(Refused::Hangup(h.reason())),
            other => panic!("expected KE2, got {other:?}"),
        };

        let mut cfg = TransportConfig::new(Role::Controller);
        cfg.udp_addrs = vec!["127.0.0.1:0".into()];
        let (peer, events) = Peer::new(cfg).await.unwrap();
        let sdp = peer.create_offer().await.unwrap();
        let mut fp = peer.local_fingerprint().await.unwrap();
        if offer_kind == Offer::WrongFingerprint {
            fp[0] ^= 1;
        }
        let offer = SessionDescription {
            sdp,
            dtls_fingerprint_sha256: fp.to_vec(),
        };
        let auth = match est.on_ke2(&ke2, password, &self.key, None, offer) {
            Ok(a) => a,
            Err(_) => {
                // The controller notices a wrong password itself and gives up.
                self.send(
                    &sid,
                    agent,
                    peer_envelope::Body::Hangup(rapport_protocol::v1::Hangup {
                        reason: ErrorCode::AuthFailed.into(),
                    }),
                    Vec::new(),
                );
                let _ = peer.close().await;
                return Err(Refused::WrongPassword);
            }
        };
        self.send(
            &sid,
            agent,
            peer_envelope::Body::OpaqueKe3(auth.ke3),
            auth.sealed,
        );
        self.webrtc(sid, agent, peer, events, auth.channel).await
    }

    /// DEVICE authentication (protocol §6.3.3) after `ConnectAccept`.
    async fn finish_device(
        &mut self,
        mut est: ControllerEstablish,
        sid: Vec<u8>,
        agent: &str,
        offer_kind: Offer,
    ) -> Result<Connected, Refused> {
        let a1 = est.start_device().unwrap();
        self.send(
            &sid,
            agent,
            peer_envelope::Body::DeviceAuth1(a1),
            Vec::new(),
        );
        let env = self.envelope().await;
        let a2 = match env.body {
            Some(peer_envelope::Body::DeviceAuth2(a)) => a,
            Some(peer_envelope::Body::Hangup(h)) => return Err(Refused::Hangup(h.reason())),
            other => panic!("expected DeviceAuth2, got {other:?}"),
        };
        let mut cfg = TransportConfig::new(Role::Controller);
        cfg.udp_addrs = vec!["127.0.0.1:0".into()];
        let (peer, events) = Peer::new(cfg).await.unwrap();
        let sdp = peer.create_offer().await.unwrap();
        let mut fp = peer.local_fingerprint().await.unwrap();
        if offer_kind == Offer::WrongFingerprint {
            fp[0] ^= 1;
        }
        let offer = SessionDescription {
            sdp,
            dtls_fingerprint_sha256: fp.to_vec(),
        };
        let auth = est.on_device_auth2(&a2, &self.key, offer).unwrap();
        self.send(
            &sid,
            agent,
            peer_envelope::Body::DeviceAuth3(auth.device_auth3),
            auth.sealed,
        );
        self.webrtc(sid, agent, peer, events, auth.channel).await
    }

    /// Answer and candidates both ways until DTLS is up.
    async fn webrtc(
        &mut self,
        sid: Vec<u8>,
        agent: &str,
        peer: Peer,
        mut events: mpsc::Receiver<Event>,
        mut channel: SealedChannel,
    ) -> Result<Connected, Refused> {
        let mut answer_fp: Option<[u8; 32]> = None;
        let mut seen = Vec::new();
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            tokio::select! {
                ev = next_event(&mut self.events) => {
                    let SignalEvent::Envelope(env) = ev else { continue };
                    match env.body {
                        Some(peer_envelope::Body::Sealed(s)) => {
                            match channel.open(&s).unwrap() {
                                sealed_payload::Body::Answer(a) => {
                                    answer_fp = Some(a.dtls_fingerprint_sha256.as_slice().try_into().unwrap());
                                    peer.accept_answer(&a.sdp).await.unwrap();
                                }
                                sealed_payload::Body::IceCandidate(c) => {
                                    let _ = peer.add_remote_candidate(IceCandidate {
                                        candidate: c.candidate,
                                        sdp_mid: (!c.sdp_mid.is_empty()).then_some(c.sdp_mid),
                                        sdp_mline_index: u16::try_from(c.sdp_mline_index).ok(),
                                    }).await;
                                }
                                _ => {}
                            }
                        }
                        Some(peer_envelope::Body::Hangup(h)) => {
                            let _ = peer.close().await;
                            return Err(Refused::Hangup(h.reason()));
                        }
                        _ => {}
                    }
                }
                ev = events.recv() => match ev.unwrap() {
                    Event::LocalCandidate(c) => {
                        let s = seal(&mut channel, sealed_payload::Body::IceCandidate(SealedCandidate {
                            candidate: c.candidate,
                            sdp_mid: c.sdp_mid.unwrap_or_default(),
                            sdp_mline_index: u32::from(c.sdp_mline_index.unwrap_or(0)),
                        }));
                        self.send(&sid, agent, peer_envelope::Body::Sealed(s), Vec::new());
                    }
                    Event::Connected => break,
                    other => seen.push(other),
                },
                _ = tokio::time::sleep_until(deadline) => panic!("WebRTC did not connect"),
            }
        }
        let fp = answer_fp.expect("answer before Connected");
        peer.verify_remote_fingerprint(&fp).await.unwrap();
        let mut c = Connected {
            sid,
            peer: Arc::new(peer),
            events,
            seen,
            session: ControllerSession::new(
                Instant::now(),
                vec![Permission::View, Permission::Input],
                0,
            ),
        };
        c.wait(|e| *e == Event::ChannelOpen(Channel::Control)).await;
        c.wait(|e| *e == Event::ChannelOpen(Channel::Input)).await;
        Ok(c)
    }
}

fn seal(channel: &mut SealedChannel, body: sealed_payload::Body) -> Sealed {
    channel.seal(body).unwrap()
}

impl Connected {
    pub(crate) async fn wait(&mut self, pred: impl Fn(&Event) -> bool) -> Event {
        if let Some(i) = self.seen.iter().position(&pred) {
            return self.seen.remove(i);
        }
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let e = tokio::time::timeout_at(deadline, self.events.recv())
                .await
                .expect("event in time")
                .expect("peer running");
            if pred(&e) {
                return e;
            }
            self.seen.push(e);
        }
    }

    async fn send(&self, o: rapport_session::Outgoing) {
        self.peer.send(o.channel, &o.data).await.unwrap();
    }

    /// Starts the session; returns once the agent acknowledged it.
    pub(crate) async fn start(&mut self) {
        let hello = self.session.hello(Instant::now());
        self.send(hello).await;
        loop {
            for ev in self.control().await {
                if let ControllerEvent::Ready { displays, .. } = ev {
                    assert_eq!(displays.len(), 1);
                    return;
                }
            }
        }
    }

    /// The next control message, answered (pings) and returned as events.
    async fn control(&mut self) -> Vec<ControllerEvent> {
        let Event::Data { data, .. } = self
            .wait(|e| {
                matches!(
                    e,
                    Event::Data {
                        channel: Channel::Control,
                        ..
                    }
                )
            })
            .await
        else {
            unreachable!()
        };
        let evs = self.session.on_control(Instant::now(), &data).unwrap();
        for ev in &evs {
            if let ControllerEvent::Send(o) = ev {
                // The agent may already have closed (after a hangup).
                let _ = self.peer.send(o.channel, &o.data).await;
            }
        }
        evs
    }

    /// Waits for a notice or hangup on the control channel.
    pub(crate) async fn until_control(
        &mut self,
        pred: impl Fn(&ControllerEvent) -> bool,
    ) -> ControllerEvent {
        loop {
            for ev in self.control().await {
                if pred(&ev) {
                    return ev;
                }
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn controller_connects_streams_and_sends_input() {
    let (agent, url) = Agent::start(true).await;
    let mut ctl = Controller::new(&url).await;
    let mut c = ctl
        .connect(&agent.id, PASSWORD, Offer::Honest)
        .await
        .expect("connected");
    c.start().await;

    // Video flows from the shared pipeline.
    c.wait(|e| matches!(e, Event::VideoFrame { .. })).await;
    assert_eq!(agent.captures.load(Ordering::SeqCst), 1);

    // Input reaches the injector, after the display layout.
    let key = c.session.key(4, true, None);
    c.send(key).await;
    agent
        .injected(|j| matches!(j, InputJob::Layout(d) if d.len() == 1))
        .await;
    agent
        .injected(|j| {
            *j == InputJob::Cmd(rapport_session::agent::InputCommand::Key {
                hid_usage: 4,
                down: true,
            })
        })
        .await;

    // The controller hangs up over DTLS: held keys are released.
    let bye = c.session.hangup(ErrorCode::EndedByPeer.into());
    c.send(bye).await;
    agent.injected(|j| *j == InputJob::ReleaseAll).await;

    // Audit design §2.1: who, how, for how long, what was used.
    let ev = agent
        .audited(|e| matches!(e, AuditEvent::SessionEnded { .. }))
        .await;
    let starts: Vec<&AuditEvent> = ev
        .iter()
        .filter(|e| matches!(e, AuditEvent::SessionStarted { .. }))
        .collect();
    let [
        AuditEvent::SessionStarted {
            controller,
            auth,
            grants,
            ..
        },
    ] = starts.as_slice()
    else {
        panic!("{ev:?}");
    };
    assert_eq!(controller.device_id, ctl.device_id);
    assert_eq!(controller.pk, audit::hex(&ctl.key.public_key().to_bytes()));
    assert_eq!(*auth, audit::AuthMethod::Password);
    assert_eq!(*grants, vec![audit::Grant::View, audit::Grant::Input]);
    let Some(AuditEvent::SessionEnded { reason, used, .. }) = ev
        .iter()
        .find(|e| matches!(e, AuditEvent::SessionEnded { .. }))
    else {
        unreachable!()
    };
    assert_eq!(*reason, audit::EndReason::ControllerHangup);
    assert_eq!(*used, vec![audit::Grant::View, audit::Grant::Input]);
    // Never the password (AGENTS.md §6 rule 6).
    assert!(!format!("{ev:?}").contains("correct horse"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_that_cannot_be_recorded_does_not_start() {
    // Audit design §3.2.
    let (agent, url) = Agent::start(true).await;
    agent.audit.fail.store(true, Ordering::SeqCst);
    let mut ctl = Controller::new(&url).await;
    let r = ctl.connect(&agent.id, PASSWORD, Offer::Honest).await;
    assert_eq!(r.err(), Some(Refused::Hangup(ErrorCode::Internal)));
    assert_eq!(agent.captures.load(Ordering::SeqCst), 0);
    // Once it can be written again, connecting works.
    agent.audit.fail.store(false, Ordering::SeqCst);
    assert!(
        ctl.connect(&agent.id, PASSWORD, Offer::Honest)
            .await
            .is_ok()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_passwords_lock_the_controller_out() {
    let (agent, url) = Agent::start(true).await;
    let mut ctl = Controller::new(&url).await;
    for _ in 0..MAX_FAILURES {
        let r = ctl
            .connect(&agent.id, b"wrong password!", Offer::Honest)
            .await;
        assert_eq!(r.err(), Some(Refused::WrongPassword));
    }
    // Locked now, even with the right password.
    match ctl.connect(&agent.id, PASSWORD, Offer::Honest).await {
        Err(Refused::Reject(ErrorCode::RateLimited, retry)) => assert!(retry > 60),
        other => panic!("expected RATE_LIMITED, got {:?}", other.err()),
    }
    // The lockout and each wrong password are recorded; the refused
    // request only counts towards the minute's summary. The last failure
    // may come after the lockout: an attempt is counted when it begins,
    // but recorded when the controller hangs up.
    agent
        .audited(|e| {
            matches!(
                e,
                AuditEvent::Lockout {
                    kind: audit::LockoutKind::Controller,
                    ..
                }
            )
        })
        .await;
    let abandoned = |e: &AuditEvent| {
        matches!(
            e,
            AuditEvent::AuthFailed {
                kind: audit::FailKind::Abandoned,
                ..
            }
        )
    };
    let ev = agent.audited_times(MAX_FAILURES as usize, abandoned).await;
    let wrong = ev.iter().filter(|e| abandoned(e)).count();
    assert_eq!(wrong, MAX_FAILURES as usize);
    assert!(!format!("{ev:?}").contains("wrong password"));
    // Another controller is not affected.
    let mut other = Controller::new(&url).await;
    assert!(
        other
            .connect(&agent.id, PASSWORD, Offer::Honest)
            .await
            .is_ok()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offer_fingerprint_must_match_its_sdp() {
    let (agent, url) = Agent::start(true).await;
    let mut ctl = Controller::new(&url).await;
    let r = ctl
        .connect(&agent.id, PASSWORD, Offer::WrongFingerprint)
        .await;
    assert_eq!(
        r.err(),
        Some(Refused::Hangup(ErrorCode::FingerprintMismatch))
    );
    assert_eq!(agent.captures.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_password_requests_are_refused() {
    let (agent, url) = Agent::start(false).await;
    let mut ctl = Controller::new(&url).await;
    let r = ctl.connect(&agent.id, PASSWORD, Offer::Honest).await;
    assert_eq!(
        r.err(),
        Some(Refused::Reject(ErrorCode::AuthMethodUnavailable, 0))
    );
    // Setting it takes effect from the next request on, no restart.
    crate::auth_store::set_password(&*agent.store, PASSWORD, &agent.pk).unwrap();
    assert!(
        ctl.connect(&agent.id, PASSWORD, Offer::Honest)
            .await
            .is_ok()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operating_controller_keeps_control() {
    let (agent, url) = Agent::start(true).await;
    let mut first = Controller::new(&url).await;
    let mut a = first
        .connect(&agent.id, PASSWORD, Offer::Honest)
        .await
        .unwrap();
    a.start().await;
    let key = a.session.key(4, true, None);
    a.send(key).await;
    agent.injected(|j| matches!(j, InputJob::Cmd(_))).await;

    let mut second = Controller::new(&url).await;
    let r = second.connect(&agent.id, PASSWORD, Offer::Honest).await;
    assert_eq!(r.err(), Some(Refused::Hangup(ErrorCode::InUseByOther)));
    agent
        .audited(|e| {
            matches!(e, AuditEvent::SessionRefused { controller, reason: audit::RefuseReason::InUseByOther, .. }
                if controller.device_id == second.device_id)
        })
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_takeover_that_cannot_be_recorded_replaces_nobody() {
    // Review L6: the old session keeps control, nothing is switched.
    let (agent, url) = Agent::start(true).await;
    let mut first = Controller::new(&url).await;
    let mut a = first
        .connect(&agent.id, PASSWORD, Offer::Honest)
        .await
        .unwrap();
    a.start().await;
    agent
        .audited(|e| matches!(e, AuditEvent::SessionStarted { .. }))
        .await;
    agent.audit.fail.store(true, Ordering::SeqCst);
    let mut second = Controller::new(&url).await;
    let r = second.connect(&agent.id, PASSWORD, Offer::Honest).await;
    assert_eq!(r.err(), Some(Refused::Hangup(ErrorCode::Internal)));
    agent.audit.fail.store(false, Ordering::SeqCst);
    // The first one still streams and can still type.
    a.wait(|e| matches!(e, Event::VideoFrame { .. })).await;
    let key = a.session.key(4, true, None);
    a.send(key).await;
    agent.injected(|j| matches!(j, InputJob::Cmd(_))).await;
    let ev = agent.audit.events();
    assert!(
        !ev.iter()
            .any(|e| matches!(e, AuditEvent::ControlSwitched { .. })),
        "{ev:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_session_is_taken_over() {
    let (agent, url) = Agent::start(true).await;
    let mut first = Controller::new(&url).await;
    let mut a = first
        .connect(&agent.id, PASSWORD, Offer::Honest)
        .await
        .unwrap();
    a.start().await;

    // The first controller only watches: the second one takes over.
    let mut second = Controller::new(&url).await;
    let mut b = second
        .connect(&agent.id, PASSWORD, Offer::Honest)
        .await
        .unwrap();
    let ev = a
        .until_control(|e| matches!(e, ControllerEvent::Notice { .. }))
        .await;
    assert!(
        matches!(ev, ControllerEvent::Notice { kind } if kind == NoticeKind::ControlTakenOver as i32)
    );
    let ev = a
        .until_control(|e| matches!(e, ControllerEvent::Hangup { .. }))
        .await;
    assert!(
        matches!(ev, ControllerEvent::Hangup { reason } if reason == ErrorCode::TakenOver as i32)
    );
    b.start().await;
    b.wait(|e| matches!(e, Event::VideoFrame { .. })).await;
    let ev = agent
        .audited(|e| matches!(e, AuditEvent::ControlSwitched { .. }))
        .await;
    assert!(ev.iter().any(|e| matches!(e,
        AuditEvent::ControlSwitched { old_controller, new_controller, why: audit::SwitchReason::Idle, .. }
            if old_controller.device_id == first.device_id && new_controller.device_id == second.device_id)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_without_ke1_frees_its_slot() {
    // Review M3: a session that never starts logging in ends after
    // `ke1_timeout` (500 ms here), not after the 60 s authentication timeout.
    let (agent, url) = Agent::start(true).await;
    let mut ctl = Controller::new(&url).await;
    let sid = ctl.request(&agent.id);
    let env = ctl.envelope_for(&sid).await;
    assert!(matches!(
        env.body,
        Some(peer_envelope::Body::ConnectAccept(_))
    ));
    let env = ctl.envelope_for(&sid).await;
    let Some(peer_envelope::Body::Hangup(h)) = env.body else {
        panic!("expected Hangup, got {env:?}");
    };
    assert_eq!(h.reason(), ErrorCode::SessionTimeout);
    // Not a failed login: the controller can still log in.
    assert!(
        ctl.connect(&agent.id, PASSWORD, Offer::Honest)
            .await
            .is_ok()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signaling_hangup_after_dtls_is_ignored() {
    // Protocol §6.8: once DTLS is up only the controller's own hangup over
    // the data channel counts; the signaling server could forge one.
    let (agent, url) = Agent::start(true).await;
    let mut ctl = Controller::new(&url).await;
    let mut c = ctl
        .connect(&agent.id, PASSWORD, Offer::Honest)
        .await
        .unwrap();
    c.start().await;
    c.wait(|e| matches!(e, Event::VideoFrame { .. })).await;
    ctl.send(
        &c.sid,
        &agent.id,
        peer_envelope::Body::Hangup(rapport_protocol::v1::Hangup {
            reason: ErrorCode::EndedByPeer.into(),
        }),
        Vec::new(),
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    c.seen.retain(|e| !matches!(e, Event::VideoFrame { .. }));
    while c.events.try_recv().is_ok() {}
    c.wait(|e| matches!(e, Event::VideoFrame { .. })).await;
}

impl Agent {
    /// Waits until the shell's view matches `pred`.
    async fn view_until(&mut self, pred: impl Fn(&View) -> bool) -> View {
        tokio::time::timeout(WAIT, async {
            loop {
                {
                    let v = self.view.borrow_and_update();
                    if pred(&v) {
                        return v.clone();
                    }
                }
                self.view.changed().await.unwrap();
            }
        })
        .await
        .expect("view did not change as expected")
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_indicator_shows_the_session_and_disconnect_ends_it() {
    // Security rule 5: while controlled, the indicator names the
    // controller; its button releases input and hangs up over DTLS.
    let (mut agent, url) = Agent::start(true).await;
    let v = agent
        .view_until(|v| v.status == ViewStatus::Online && v.device_id.is_some())
        .await;
    assert!(v.sessions.is_empty());

    let mut ctl = Controller::new(&url).await;
    let mut c = ctl
        .connect(&agent.id, PASSWORD, Offer::Honest)
        .await
        .unwrap();
    c.start().await;
    let key = c.session.key(4, true, None);
    c.send(key).await;
    agent.injected(|j| matches!(j, InputJob::Cmd(_))).await;

    let v = agent.view_until(|v| v.sessions.len() == 1).await;
    let (session, peer) = v.sessions[0].clone();
    assert_eq!(peer, ctl.device_id);

    agent.shell.send(ShellCommand::EndSession(session)).unwrap();
    agent.injected(|j| *j == InputJob::ReleaseAll).await;
    let ev = c
        .until_control(|e| matches!(e, ControllerEvent::Hangup { .. }))
        .await;
    assert!(
        matches!(ev, ControllerEvent::Hangup { reason } if reason == ErrorCode::EndedByLocalUser as i32)
    );
    agent.view_until(|v| v.sessions.is_empty()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_controller_is_told_when_a_fault_ends_the_session() {
    // Without the hangup it would wait 30 s for the agent to come back.
    let (agent, url) = Agent::start(true).await;
    let mut ctl = Controller::new(&url).await;
    let mut c = ctl
        .connect(&agent.id, PASSWORD, Offer::Honest)
        .await
        .unwrap();
    c.start().await;
    c.wait(|e| matches!(e, Event::VideoFrame { .. })).await;
    agent.broken.store(true, Ordering::SeqCst);
    let ev = c
        .until_control(|e| matches!(e, ControllerEvent::Hangup { .. }))
        .await;
    assert!(
        matches!(ev, ControllerEvent::Hangup { reason } if reason == ErrorCode::Internal as i32)
    );
}

// -- trusted devices (docs/stage2-trusted-devices-design.md) -----------------

fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

impl Agent {
    fn trust(&self, ctl: &Controller) {
        self.controllers
            .add_trusted(
                &ctl.key.public_key().to_bytes(),
                "test",
                &ctl.device_id,
                crate::controllers::AddedHow::LocalConfirm,
                now_s(),
            )
            .unwrap();
    }
}

impl Connected {
    /// Waits for a raw control message matching `pred` (pings answered).
    async fn raw_control(
        &mut self,
        pred: impl Fn(&rapport_protocol::v1::control_message::Body) -> bool,
    ) -> rapport_protocol::v1::control_message::Body {
        use prost::Message as _;
        loop {
            let Event::Data { data, .. } = self
                .wait(|e| {
                    matches!(
                        e,
                        Event::Data {
                            channel: Channel::Control,
                            ..
                        }
                    )
                })
                .await
            else {
                unreachable!()
            };
            let msg = rapport_protocol::v1::ControlMessage::decode(data.as_slice()).unwrap();
            for ev in self.session.on_control(Instant::now(), &data).unwrap() {
                if let ControllerEvent::Send(o) = ev {
                    let _ = self.peer.send(o.channel, &o.data).await;
                }
            }
            if let Some(b) = msg.body
                && pred(&b)
            {
                return b;
            }
        }
    }

    async fn send_control(&self, body: rapport_protocol::v1::control_message::Body) {
        use prost::Message as _;
        let data = rapport_protocol::v1::ControlMessage { body: Some(body) }.encode_to_vec();
        self.peer.send(Channel::Control, &data).await.unwrap();
    }

    async fn trust_result(&mut self) -> rapport_protocol::v1::TrustOutcome {
        use rapport_protocol::v1::control_message::Body as C;
        let C::TrustResult(r) = self.raw_control(|b| matches!(b, C::TrustResult(_))).await else {
            unreachable!()
        };
        r.outcome()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trusted_device_connects_without_a_password() {
    // No password set at all: only DEVICE can work.
    let (agent, url) = Agent::start(false).await;
    let mut ctl = Controller::new(&url).await;
    agent.trust(&ctl);
    let mut c = ctl
        .connect_as(&agent.id, Login::Device(&agent.pk), Offer::Honest)
        .await
        .expect("connected");
    c.start().await;
    c.wait(|e| matches!(e, Event::VideoFrame { .. })).await;
    let ev = agent
        .audited(|e| matches!(e, AuditEvent::SessionStarted { .. }))
        .await;
    assert!(ev.iter().any(|e| matches!(
        e,
        AuditEvent::SessionStarted {
            auth: audit::AuthMethod::Device,
            ..
        }
    )));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_removed_during_login_is_refused() {
    let (agent, url) = Agent::start(true).await;
    let mut ctl = Controller::new(&url).await;
    agent.trust(&ctl);
    // Accepted as DEVICE, then removed before DeviceAuth3 (review N2).
    use rapport_protocol::v1::AuthMethod;
    let (mut est, req) = ControllerEstablish::with_preferred_auth(
        rapport_crypto::SessionId::random().unwrap(),
        &ctl.key.public_key(),
        &agent.id,
        version_info(),
        &[AuthMethod::AuthDevice, AuthMethod::AuthOpaque],
    );
    let sid = est.session_id().as_bytes().to_vec();
    ctl.send(
        &sid,
        &agent.id,
        peer_envelope::Body::ConnectRequest(req),
        Vec::new(),
    );
    let Some(peer_envelope::Body::ConnectAccept(raw)) = ctl.envelope().await.body else {
        panic!("not accepted");
    };
    est.on_accept(&raw, Some(&agent.pk), PROTOCOL_MAJOR)
        .unwrap();
    ctl.send(
        &sid,
        &agent.id,
        peer_envelope::Body::DeviceAuth1(est.start_device().unwrap()),
        Vec::new(),
    );
    let Some(peer_envelope::Body::DeviceAuth2(a2)) = ctl.envelope().await.body else {
        panic!("no DeviceAuth2");
    };
    agent
        .controllers
        .remove(&ctl.key.public_key().to_bytes())
        .unwrap();
    let offer = SessionDescription {
        sdp: "v=0".into(),
        dtls_fingerprint_sha256: vec![0; 32],
    };
    let auth = est.on_device_auth2(&a2, &ctl.key, offer).unwrap();
    ctl.send(
        &sid,
        &agent.id,
        peer_envelope::Body::DeviceAuth3(auth.device_auth3),
        auth.sealed,
    );
    let Some(peer_envelope::Body::Hangup(h)) = ctl.envelope().await.body else {
        panic!("expected a hangup");
    };
    assert_eq!(h.reason(), ErrorCode::AuthFailed);
    agent
        .audited(|e| {
            matches!(
                e,
                AuditEvent::AuthFailed {
                    kind: audit::FailKind::Proof,
                    ..
                }
            )
        })
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_allowlist_refuses_unlisted_controllers() {
    let (agent, url) = Agent::start(true).await;
    agent.controllers.set_allowlist(true).unwrap();
    let mut ctl = Controller::new(&url).await;
    let r = ctl.connect(&agent.id, PASSWORD, Offer::Honest).await;
    assert_eq!(r.err(), Some(Refused::Reject(ErrorCode::NotAllowed, 0)));
    // Listed (password still needed): it gets in.
    agent
        .controllers
        .add_allowed(&ctl.key.public_key().to_bytes(), "", &ctl.device_id, 0)
        .unwrap();
    assert!(
        ctl.connect(&agent.id, PASSWORD, Offer::Honest)
            .await
            .is_ok()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trust_request_is_confirmed_locally_with_input_paused() {
    use rapport_protocol::v1::control_message::Body as C;
    use rapport_protocol::v1::{TrustOutcome, TrustRequest};
    let (mut agent, url) = Agent::start(true).await;
    let mut ctl = Controller::new(&url).await;
    let mut c = ctl
        .connect(&agent.id, PASSWORD, Offer::Honest)
        .await
        .unwrap();
    c.start().await;

    // Not operating yet (no input sent): refused.
    c.send_control(C::TrustRequest(TrustRequest { name: "PC".into() }))
        .await;
    assert_eq!(c.trust_result().await, TrustOutcome::TrustNotAllowed);

    let key = c.session.key(4, true, None);
    c.send(key).await;
    agent.injected(|j| matches!(j, InputJob::Cmd(_))).await;
    c.send_control(C::TrustRequest(TrustRequest {
        name: "Pat's\u{7} PC".into(),
    }))
    .await;
    let v = agent.view_until(|v| v.trust_prompt.is_some()).await;
    let prompt = v.trust_prompt.unwrap();
    assert_eq!(prompt.name, "Pat's PC");
    assert_eq!(prompt.device_id, ctl.device_id);
    // Held keys were released, and remote input does nothing now: not
    // even input queued for the injector before the prompt opened.
    agent.injected(|j| *j == InputJob::ReleaseAll).await;
    let queued = InputJob::Cmd(rapport_session::agent::InputCommand::Key {
        hid_usage: 40,
        down: true,
    });
    assert!(!agent.gate.admits(&queued));
    assert!(agent.gate.admits(&InputJob::ReleaseAll));
    let key = c.session.key(5, true, None);
    c.send(key).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        agent
            .input
            .try_iter()
            .all(|j| !matches!(j, InputJob::Cmd(_)))
    );

    agent
        .shell
        .send(ShellCommand::TrustAnswer {
            session: prompt.session,
            allow: true,
        })
        .unwrap();
    assert_eq!(c.trust_result().await, TrustOutcome::TrustGranted);
    agent.view_until(|v| v.trust_prompt.is_none()).await;
    assert!(agent.gate.admits(&queued));
    assert!(
        agent
            .controllers
            .trusted_key(&ctl.key.public_key().to_bytes())
            .is_some()
    );
    agent
        .audited(|e| {
            matches!(
                e,
                AuditEvent::TrustedDeviceAdded {
                    how: audit::TrustAdded::LocalConfirm,
                    ..
                }
            )
        })
        .await;
    // Input works again.
    let key = c.session.key(6, true, None);
    c.send(key).await;
    agent
        .injected(|j| {
            *j == InputJob::Cmd(rapport_session::agent::InputCommand::Key {
                hid_usage: 6,
                down: true,
            })
        })
        .await;

    // It removes itself again.
    c.send_control(C::TrustRemoveSelf(rapport_protocol::v1::TrustRemoveSelf {}))
        .await;
    assert_eq!(c.trust_result().await, TrustOutcome::TrustRemoved);
    assert!(
        agent
            .controllers
            .trusted_key(&ctl.key.public_key().to_bytes())
            .is_none()
    );
}
