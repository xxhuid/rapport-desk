//! Establishment tests: both state machines against each other, plus every
//! failure path from `docs/stage2-agent-design.md` §9.1.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use super::*;
use rapport_protocol::PROTOCOL_MAJOR;

const PASSWORD: &[u8] = b"correct horse battery staple";
const NOW_S: u64 = 1_800_000_000;
const DEVICE_ID: &str = "12345678903";

/// Registering a password runs Argon2id (64 MiB); do it once.
fn fixture() -> &'static (Vec<u8>, Vec<u8>) {
    static F: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    F.get_or_init(|| {
        let agent = IdentityKey::generate().unwrap();
        let record = PasswordRecord::register(PASSWORD, &agent.public_key()).unwrap();
        (agent.to_secret_bytes().to_vec(), record.to_bytes().to_vec())
    })
}

fn agent_key() -> IdentityKey {
    IdentityKey::from_secret_bytes(&fixture().0).unwrap()
}

fn record() -> PasswordRecord {
    PasswordRecord::from_bytes(&fixture().1).unwrap()
}

fn version() -> VersionInfo {
    VersionInfo {
        protocol_major: PROTOCOL_MAJOR,
        client_version: "0.2.0".into(),
        ..Default::default()
    }
}

fn offer() -> SessionDescription {
    SessionDescription {
        sdp: "v=0\r\n".into(),
        dtls_fingerprint_sha256: vec![0xab; FINGERPRINT_LEN],
    }
}

/// Counts attempts begun and withdrawn.
#[derive(Default, Clone)]
struct Counter(Arc<(AtomicU32, AtomicU32)>);

struct CountedAttempt(Counter);

impl Attempt for CountedAttempt {
    fn succeed(self: Box<Self>) {
        self.0.0.1.fetch_add(1, Ordering::SeqCst);
    }
}

impl Counter {
    fn begin(&self) -> Box<dyn Attempt> {
        self.0.0.fetch_add(1, Ordering::SeqCst);
        Box::new(CountedAttempt(self.clone()))
    }
    /// (begun, withdrawn)
    fn get(&self) -> (u32, u32) {
        (
            self.0.0.load(Ordering::SeqCst),
            self.0.1.load(Ordering::SeqCst),
        )
    }
}

struct FakeTotp {
    good: &'static str,
    used: bool,
    fault: bool,
}

impl SecondFactor for FakeTotp {
    fn verify(&mut self, code: &str, _now_s: u64) -> std::result::Result<(), SecondFactorError> {
        if self.fault {
            return Err(SecondFactorError::LocalFault);
        }
        if code == self.good && !self.used {
            self.used = true;
            Ok(())
        } else {
            Err(SecondFactorError::Invalid)
        }
    }
}

struct Pair {
    now: Instant,
    agent: AgentEstablish,
    ctl: ControllerEstablish,
    ctl_key: IdentityKey,
    counter: Counter,
}

/// Request → accept → C has the accept. `totp`: A requires a second factor.
fn connect(totp: bool) -> Pair {
    let now = Instant::now();
    let ctl_key = IdentityKey::generate().unwrap();
    let (mut ctl, req) =
        ControllerEstablish::new(&ctl_key.public_key(), DEVICE_ID, version()).unwrap();
    let incoming =
        IncomingRequest::parse(ctl.session_id().as_bytes(), &req, PROTOCOL_MAJOR, DEVICE_ID)
            .unwrap();
    assert_eq!(incoming.controller_pk, ctl_key.public_key());
    let (agent, accept) =
        AgentEstablish::accept(now, &incoming, &agent_key().public_key(), version(), totp).unwrap();
    let accepted = ctl.on_accept(&accept, None, PROTOCOL_MAJOR).unwrap();
    assert_eq!(accepted.agent_pk, agent_key().public_key());
    assert_eq!(accepted.method, AuthMethod::AuthOpaque);
    Pair {
        now,
        agent,
        ctl,
        ctl_key,
        counter: Counter::default(),
    }
}

impl Pair {
    /// KE1 → KE2; returns KE2.
    fn ke1(&mut self, password: &[u8]) -> Vec<u8> {
        let ke1 = self.ctl.start_password(password).unwrap();
        self.agent
            .on_ke1(self.now, &record(), &ke1, self.counter.begin())
            .unwrap()
    }

    /// Feeds KE3 and the sealed messages to A.
    fn finish(
        &mut self,
        ke3: &[u8],
        sealed: &[Sealed],
        sf: Option<&mut FakeTotp>,
    ) -> Result<AgentProgress> {
        self.agent.on_ke3(self.now, ke3)?;
        let mut sf = sf;
        let mut last = Ok(AgentProgress::NeedMore);
        for s in sealed {
            let dyn_sf = sf.as_deref_mut().map(|t| t as &mut dyn SecondFactor);
            last = self.agent.on_sealed(self.now, NOW_S, s, dyn_sf);
            if last.is_err() {
                break;
            }
        }
        last
    }
}

fn authenticated(p: Result<AgentProgress>) -> Box<AgentAuthenticated> {
    match p {
        Ok(AgentProgress::Authenticated(a)) => a,
        other => panic!("expected Authenticated, got {other:?}"),
    }
}

fn auth_failed(r: Result<impl std::fmt::Debug>) {
    match r {
        Err(f) => assert_eq!(f.code, ErrorCode::AuthFailed, "{f}"),
        Ok(v) => panic!("expected AUTH_FAILED, got {v:?}"),
    }
}

/// AUTH_FAILED of the given kind.
fn failed_as(r: Result<impl std::fmt::Debug>, kind: FailureKind) {
    match r {
        Err(f) => {
            assert_eq!(f.code, ErrorCode::AuthFailed, "{f}");
            assert_eq!(f.kind, kind, "{f}");
        }
        Ok(v) => panic!("expected AUTH_FAILED ({kind:?}), got {v:?}"),
    }
}

fn totp(good: &'static str) -> FakeTotp {
    FakeTotp {
        good,
        used: false,
        fault: false,
    }
}

/// Runs a full successful handshake without TOTP; returns the pair after
/// `Authenticated` and C's result.
fn authenticated_pair() -> (Pair, ControllerAuthenticated) {
    let mut p = connect(false);
    let ke2 = p.ke1(PASSWORD);
    let c = p
        .ctl
        .on_ke2(&ke2, PASSWORD, &p.ctl_key, None, offer())
        .unwrap();
    authenticated(p.finish(&c.ke3, &c.sealed, None));
    (p, c)
}

#[test]
fn success_without_second_factor() {
    let mut p = connect(false);
    let ke2 = p.ke1(PASSWORD);
    let c = p
        .ctl
        .on_ke2(&ke2, PASSWORD, &p.ctl_key, None, offer())
        .unwrap();
    assert_eq!(c.sealed.len(), 2);
    let a = authenticated(p.finish(&c.ke3, &c.sealed, None));
    assert_eq!(a.offer, offer());
    assert_eq!(a.controller_pk, p.ctl_key.public_key());
    assert_eq!(p.counter.get(), (1, 1), "the counted failure is withdrawn");

    // The channels interoperate in both directions afterwards.
    let (mut a_ch, mut c_ch) = (a.channel, c.channel);
    let answer = a_ch.seal(sealed_payload::Body::Answer(offer())).unwrap();
    assert_eq!(
        c_ch.open(&answer).unwrap(),
        sealed_payload::Body::Answer(offer())
    );
    let cand = c_ch
        .seal(sealed_payload::Body::IceEnd(Default::default()))
        .unwrap();
    assert!(matches!(
        a_ch.open(&cand).unwrap(),
        sealed_payload::Body::IceEnd(_)
    ));
}

#[test]
fn success_with_totp() {
    let mut p = connect(true);
    let ke2 = p.ke1(PASSWORD);
    let c = p
        .ctl
        .on_ke2(&ke2, PASSWORD, &p.ctl_key, Some("123456"), offer())
        .unwrap();
    assert_eq!(c.sealed.len(), 3);
    let mut totp = FakeTotp {
        good: "123456",
        used: false,
        fault: false,
    };
    authenticated(p.finish(&c.ke3, &c.sealed, Some(&mut totp)));
    assert!(totp.used);
    assert_eq!(p.counter.get(), (1, 1));
}

#[test]
fn wrong_password_fails_at_the_controller_and_stays_counted() {
    let mut p = connect(false);
    let ke1 = p.ctl.start_password(b"wrong password!!").unwrap();
    let ke2 = p
        .agent
        .on_ke1(p.now, &record(), &ke1, p.counter.begin())
        .unwrap();
    failed_as(
        p.ctl
            .on_ke2(&ke2, b"wrong password!!", &p.ctl_key, None, offer()),
        FailureKind::Password,
    );
    // C hangs up; A never sees KE3 and the attempt times out, still counted.
    let later = p.now + AUTH_TIMEOUT;
    failed_as(p.agent.check_timeout(later), FailureKind::Timeout);
    assert_eq!(p.counter.get(), (1, 0));
}

#[test]
fn guessing_without_ke3_is_counted() {
    // An attacker learns from KE2 whether a guess was right and never sends
    // KE3: the failure must already be on record.
    let mut p = connect(false);
    p.ke1(b"guess guess guess");
    drop(p.agent);
    assert_eq!(p.counter.get(), (1, 0));
}

#[test]
fn malformed_ke1_is_counted_and_final() {
    let mut p = connect(false);
    auth_failed(
        p.agent
            .on_ke1(p.now, &record(), &[1, 2, 3], p.counter.begin()),
    );
    assert_eq!(p.counter.get(), (1, 0));
    auth_failed(p.agent.on_ke3(p.now, &[0; 64]));
    auth_failed(p.agent.check_timeout(p.now));
}

#[test]
fn tampered_ke3_fails() {
    let mut p = connect(false);
    let ke2 = p.ke1(PASSWORD);
    let mut c = p
        .ctl
        .on_ke2(&ke2, PASSWORD, &p.ctl_key, None, offer())
        .unwrap();
    c.ke3[0] ^= 1;
    failed_as(p.finish(&c.ke3, &c.sealed, None), FailureKind::Password);
    assert_eq!(p.counter.get(), (1, 0));
}

#[test]
fn tampered_accept_bytes_break_the_transcript() {
    let now = Instant::now();
    let ctl_key = IdentityKey::generate().unwrap();
    let (mut ctl, req) =
        ControllerEstablish::new(&ctl_key.public_key(), DEVICE_ID, version()).unwrap();
    let incoming =
        IncomingRequest::parse(ctl.session_id().as_bytes(), &req, PROTOCOL_MAJOR, DEVICE_ID)
            .unwrap();
    let (mut agent, accept) =
        AgentEstablish::accept(now, &incoming, &agent_key().public_key(), version(), false)
            .unwrap();
    // A relay re-encodes the accept with an extra unknown field: still a
    // valid ConnectAccept, but not the bytes A sent.
    let mut relayed = accept.clone();
    relayed.extend_from_slice(&[0xc8, 0x3e, 0x01]);
    ctl.on_accept(&relayed, None, PROTOCOL_MAJOR).unwrap();
    let ke1 = ctl.start_password(PASSWORD).unwrap();
    let ke2 = agent
        .on_ke1(now, &record(), &ke1, Counter::default().begin())
        .unwrap();
    auth_failed(ctl.on_ke2(&ke2, PASSWORD, &ctl_key, None, offer()));
}

/// Runs KE1..KE3 and lets the test choose the sealed messages C sends.
fn crafted(
    totp: bool,
    bodies: impl FnOnce(Signature, &rapport_crypto::TranscriptHash) -> Vec<sealed_payload::Body>,
) -> (Pair, ControllerAuthenticated) {
    let mut p = connect(totp);
    let ke2 = p.ke1(PASSWORD);
    let key = IdentityKey::from_secret_bytes(&*p.ctl_key.to_secret_bytes()).unwrap();
    let c = p.ctl.on_ke2_with(&ke2, PASSWORD, bodies, &key).unwrap();
    (p, c)
}

fn proof(sig: Signature) -> sealed_payload::Body {
    sealed_payload::Body::ControllerProof(ControllerProof {
        signature: sig.to_bytes().to_vec(),
    })
}

#[test]
fn offer_before_proof_fails() {
    let (mut p, c) = crafted(false, |sig, _| {
        vec![sealed_payload::Body::Offer(offer()), proof(sig)]
    });
    auth_failed(p.finish(&c.ke3, &c.sealed, None));
    assert_eq!(p.counter.get(), (1, 0));
}

#[test]
fn proof_from_another_key_fails() {
    let other = IdentityKey::generate().unwrap();
    let (mut p, c) = crafted(false, |_, th| {
        // Right transcript, wrong key.
        let sig = sign_transcript(&other, TranscriptSignature::ControllerPossession, th);
        vec![proof(sig), sealed_payload::Body::Offer(offer())]
    });
    failed_as(p.finish(&c.ke3, &c.sealed, None), FailureKind::Proof);
}

#[test]
fn proof_for_another_purpose_fails() {
    // The controller's own key, but a DEVICE-authentication signature: the
    // domain label must not be interchangeable.
    let mut p = connect(false);
    let ke2 = p.ke1(PASSWORD);
    let key = IdentityKey::from_secret_bytes(&*p.ctl_key.to_secret_bytes()).unwrap();
    let signer = IdentityKey::from_secret_bytes(&*p.ctl_key.to_secret_bytes()).unwrap();
    let c = p
        .ctl
        .on_ke2_with(
            &ke2,
            PASSWORD,
            |_, th| {
                let sig = sign_transcript(&signer, TranscriptSignature::DeviceAuthController, th);
                vec![proof(sig), sealed_payload::Body::Offer(offer())]
            },
            &key,
        )
        .unwrap();
    auth_failed(p.finish(&c.ke3, &c.sealed, None));
}

#[test]
fn garbage_proof_fails() {
    let (mut p, c) = crafted(false, |_, _| {
        vec![
            sealed_payload::Body::ControllerProof(ControllerProof {
                signature: vec![1; 10],
            }),
            sealed_payload::Body::Offer(offer()),
        ]
    });
    auth_failed(p.finish(&c.ke3, &c.sealed, None));
}

#[test]
fn missing_second_factor_fails() {
    let (mut p, c) = crafted(true, |sig, _| {
        vec![proof(sig), sealed_payload::Body::Offer(offer())]
    });
    let mut totp = FakeTotp {
        good: "123456",
        used: false,
        fault: false,
    };
    failed_as(
        p.finish(&c.ke3, &c.sealed, Some(&mut totp)),
        FailureKind::SecondFactor,
    );
    assert_eq!(p.counter.get(), (1, 0));
}

#[test]
fn wrong_or_reused_second_factor_fails() {
    for (code, used) in [("000000", false), ("123456", true)] {
        let mut p = connect(true);
        let ke2 = p.ke1(PASSWORD);
        let c = p
            .ctl
            .on_ke2(&ke2, PASSWORD, &p.ctl_key, Some(code), offer())
            .unwrap();
        let mut totp = FakeTotp {
            good: "123456",
            used,
            fault: false,
        };
        failed_as(
            p.finish(&c.ke3, &c.sealed, Some(&mut totp)),
            FailureKind::SecondFactor,
        );
        assert_eq!(p.counter.get(), (1, 0));
    }
}

#[test]
fn second_factor_save_failure_refuses() {
    let mut p = connect(true);
    let ke2 = p.ke1(PASSWORD);
    let c = p
        .ctl
        .on_ke2(&ke2, PASSWORD, &p.ctl_key, Some("123456"), offer())
        .unwrap();
    let mut totp = FakeTotp {
        good: "123456",
        used: false,
        fault: true,
    };
    // INTERNAL, not a wrong code: it must not count against the TOTP limit.
    let f = p.finish(&c.ke3, &c.sealed, Some(&mut totp)).unwrap_err();
    assert_eq!((f.code, f.kind), (ErrorCode::Internal, FailureKind::Local));
    // Still a counted attempt, and final.
    assert_eq!(p.counter.get(), (1, 0));
    assert!(
        p.agent
            .on_sealed(p.now, NOW_S, &c.sealed[2], Some(&mut totp))
            .is_err()
    );
}

#[test]
fn second_factor_required_but_unavailable_is_internal() {
    let mut p = connect(true);
    let ke2 = p.ke1(PASSWORD);
    let c = p
        .ctl
        .on_ke2(&ke2, PASSWORD, &p.ctl_key, Some("123456"), offer())
        .unwrap();
    let f = p.finish(&c.ke3, &c.sealed, None).unwrap_err();
    assert_eq!((f.code, f.kind), (ErrorCode::Internal, FailureKind::Local));
}

#[test]
fn replayed_and_skipped_sealed_messages_fail() {
    // Replay the proof.
    let mut p = connect(false);
    let ke2 = p.ke1(PASSWORD);
    let c = p
        .ctl
        .on_ke2(&ke2, PASSWORD, &p.ctl_key, None, offer())
        .unwrap();
    let replay = [c.sealed[0].clone(), c.sealed[0].clone()];
    let r = p.finish(&c.ke3, &replay, None);
    assert_eq!(r.unwrap_err().code, ErrorCode::SealedDecryptFailed);
    // Afterwards nothing is accepted, not even the right message.
    let again = p.agent.on_sealed(p.now, NOW_S, &c.sealed[1], None);
    assert_eq!(again.unwrap_err().code, ErrorCode::SealedDecryptFailed);
    assert_eq!(p.counter.get(), (1, 0));

    // Skip the proof.
    let mut p = connect(false);
    let ke2 = p.ke1(PASSWORD);
    let c = p
        .ctl
        .on_ke2(&ke2, PASSWORD, &p.ctl_key, None, offer())
        .unwrap();
    let r = p.finish(&c.ke3, &c.sealed[1..], None);
    assert_eq!(r.unwrap_err().code, ErrorCode::SealedDecryptFailed);
}

#[test]
fn bad_offer_fingerprint_fails() {
    let mut bad = offer();
    bad.dtls_fingerprint_sha256.pop();
    let (mut p, c) = crafted(false, move |sig, _| {
        vec![proof(sig), sealed_payload::Body::Offer(bad)]
    });
    let r = p.finish(&c.ke3, &c.sealed, None);
    assert_eq!(r.unwrap_err().code, ErrorCode::FingerprintMismatch);
    assert_eq!(p.counter.get(), (1, 0));
    // C refuses to send one too.
    let mut p = connect(false);
    let ke2 = p.ke1(PASSWORD);
    let mut bad = offer();
    bad.sdp.clear();
    assert!(p.ctl.on_ke2(&ke2, PASSWORD, &p.ctl_key, None, bad).is_err());
}

#[test]
fn out_of_order_messages_fail() {
    let mut p = connect(false);
    failed_as(p.agent.on_ke3(p.now, &[0; 64]), FailureKind::Protocol);
    // Once failed, KE1 is refused as well. The caller counted an attempt
    // before calling; it stays counted.
    let ke1 = p.ctl.start_password(PASSWORD).unwrap();
    auth_failed(p.agent.on_ke1(p.now, &record(), &ke1, p.counter.begin()));
    assert_eq!(p.counter.get(), (1, 0));

    let mut p = connect(false);
    let s = Sealed {
        seq: 0,
        ciphertext: vec![0; 32],
    };
    auth_failed(p.agent.on_sealed(p.now, NOW_S, &s, None));
}

#[test]
fn timeout_ends_the_attempt() {
    let mut p = connect(false);
    assert!(
        p.agent
            .check_timeout(p.now + AUTH_TIMEOUT - Duration::from_millis(1))
            .is_ok()
    );
    let ke1 = p.ctl.start_password(PASSWORD).unwrap();
    failed_as(
        p.agent
            .on_ke1(p.now + AUTH_TIMEOUT, &record(), &ke1, p.counter.begin()),
        FailureKind::Timeout,
    );
    assert_eq!(p.counter.get(), (1, 0));
}

#[test]
fn timeout_during_the_sealed_phase_keeps_the_count() {
    let mut p = connect(true);
    let ke2 = p.ke1(PASSWORD);
    let c = p
        .ctl
        .on_ke2(&ke2, PASSWORD, &p.ctl_key, Some("123456"), offer())
        .unwrap();
    p.agent.on_ke3(p.now, &c.ke3).unwrap();
    p.agent.on_sealed(p.now, NOW_S, &c.sealed[0], None).unwrap();
    let late = p.now + AUTH_TIMEOUT;
    let mut sf = totp("123456");
    failed_as(
        p.agent.on_sealed(late, NOW_S, &c.sealed[1], Some(&mut sf)),
        FailureKind::Timeout,
    );
    assert!(!sf.used, "the code is not checked after the timeout");
    assert_eq!(p.counter.get(), (1, 0));
}

#[test]
fn identity_change_stops_the_controller() {
    let now = Instant::now();
    let ctl_key = IdentityKey::generate().unwrap();
    let (mut ctl, req) =
        ControllerEstablish::new(&ctl_key.public_key(), DEVICE_ID, version()).unwrap();
    let incoming =
        IncomingRequest::parse(ctl.session_id().as_bytes(), &req, PROTOCOL_MAJOR, DEVICE_ID)
            .unwrap();
    let (_agent, accept) =
        AgentEstablish::accept(now, &incoming, &agent_key().public_key(), version(), false)
            .unwrap();
    let pinned = IdentityKey::generate().unwrap().public_key();
    assert_eq!(
        ctl.on_accept(&accept, Some(&pinned), PROTOCOL_MAJOR),
        Err(ControllerFailure::IdentityChanged {
            offered: agent_key().public_key().to_bytes()
        })
    );
    assert!(ctl.start_password(PASSWORD).is_err());
}

#[test]
fn accept_with_other_method_or_version_is_refused() {
    let ctl_key = IdentityKey::generate().unwrap();
    let agent_pk = agent_key().public_key().to_bytes().to_vec();
    for accept in [
        ConnectAccept {
            agent_pk: agent_pk.clone(),
            version: Some(version()),
            auth_method: AuthMethod::AuthSpake2.into(),
        },
        ConnectAccept {
            agent_pk: agent_pk.clone(),
            version: Some(VersionInfo {
                protocol_major: 99,
                ..version()
            }),
            auth_method: AuthMethod::AuthOpaque.into(),
        },
        ConnectAccept {
            agent_pk: vec![0; 32],
            version: Some(version()),
            auth_method: AuthMethod::AuthOpaque.into(),
        },
    ] {
        let (mut ctl, _) =
            ControllerEstablish::new(&ctl_key.public_key(), DEVICE_ID, version()).unwrap();
        assert!(matches!(
            ctl.on_accept(&accept.encode_to_vec(), None, PROTOCOL_MAJOR),
            Err(ControllerFailure::Other(_))
        ));
    }
}

#[test]
fn incoming_request_checks() {
    let ctl_key = IdentityKey::generate().unwrap();
    let (_, req) = ControllerEstablish::new(&ctl_key.public_key(), DEVICE_ID, version()).unwrap();
    let parse = |sid: &[u8], raw: &[u8], major, id| IncomingRequest::parse(sid, raw, major, id);
    assert!(parse(&[1; 16], &req, PROTOCOL_MAJOR, DEVICE_ID).is_ok());
    let code = |r: Result<IncomingRequest>| r.unwrap_err().code;
    assert_eq!(
        code(parse(&[1; 15], &req, PROTOCOL_MAJOR, DEVICE_ID)),
        ErrorCode::MalformedMessage
    );
    assert_eq!(
        code(parse(&[1; 16], &req, PROTOCOL_MAJOR + 1, DEVICE_ID)),
        ErrorCode::ProtocolUnsupported
    );
    // A request routed to the wrong agent (the server is not trusted).
    assert_eq!(
        code(parse(&[1; 16], &req, PROTOCOL_MAJOR, "98765432109")),
        ErrorCode::NotAllowed
    );
    assert!(parse(&[1; 16], &[0xff, 0xff], PROTOCOL_MAJOR, DEVICE_ID).is_err());
    let bad_key = ConnectRequest {
        target_device_id: DEVICE_ID.into(),
        controller_pk: vec![0; 32],
        version: Some(version()),
        ..Default::default()
    };
    assert_eq!(
        code(parse(
            &[1; 16],
            &bad_key.encode_to_vec(),
            PROTOCOL_MAJOR,
            DEVICE_ID
        )),
        ErrorCode::MalformedMessage
    );
    // The version is checked before anything else in the request.
    let bad_both = ConnectRequest {
        version: Some(VersionInfo {
            protocol_major: PROTOCOL_MAJOR + 1,
            ..version()
        }),
        ..bad_key
    };
    assert_eq!(
        code(parse(
            &[1; 16],
            &bad_both.encode_to_vec(),
            PROTOCOL_MAJOR,
            DEVICE_ID
        )),
        ErrorCode::ProtocolUnsupported
    );
}

#[test]
fn controller_without_opaque_is_refused() {
    let ctl_key = IdentityKey::generate().unwrap();
    for (methods, ok) in [
        (vec![], true),
        (
            vec![AuthMethod::AuthSpake2.into(), AuthMethod::AuthOpaque.into()],
            true,
        ),
        (vec![AuthMethod::AuthSpake2.into()], false),
    ] {
        let req = ConnectRequest {
            target_device_id: DEVICE_ID.into(),
            controller_pk: ctl_key.public_key().to_bytes().to_vec(),
            version: Some(version()),
            preferred_auth: methods,
            ..Default::default()
        };
        let incoming =
            IncomingRequest::parse(&[1; 16], &req.encode_to_vec(), PROTOCOL_MAJOR, DEVICE_ID)
                .unwrap();
        let r = AgentEstablish::accept(
            Instant::now(),
            &incoming,
            &agent_key().public_key(),
            version(),
            false,
        );
        match r {
            Ok(_) => assert!(ok),
            Err(f) => {
                assert!(!ok);
                assert_eq!(f.code, ErrorCode::AuthMethodUnavailable);
            }
        }
    }
}

#[test]
fn controller_learns_the_agent_key_with_the_result() {
    let (p, c) = authenticated_pair();
    assert_eq!(c.agent_pk, agent_key().public_key());
    drop(p);
}

#[test]
fn sealed_message_before_ke3_fails() {
    let mut p = connect(false);
    let ke2 = p.ke1(PASSWORD);
    let c = p
        .ctl
        .on_ke2(&ke2, PASSWORD, &p.ctl_key, None, offer())
        .unwrap();
    failed_as(
        p.agent.on_sealed(p.now, NOW_S, &c.sealed[0], None),
        FailureKind::Protocol,
    );
    // KE3 is no longer accepted either.
    auth_failed(p.agent.on_ke3(p.now, &c.ke3));
    assert_eq!(p.counter.get(), (1, 0));
}

#[test]
fn unrequested_second_factor_fails() {
    let mut p = connect(false);
    let ke2 = p.ke1(PASSWORD);
    let c = p
        .ctl
        .on_ke2(&ke2, PASSWORD, &p.ctl_key, Some("123456"), offer())
        .unwrap();
    failed_as(p.finish(&c.ke3, &c.sealed, None), FailureKind::Protocol);
    assert_eq!(p.counter.get(), (1, 0));
}

#[test]
fn second_factor_before_proof_fails() {
    let (mut p, c) = crafted(true, |sig, _| {
        vec![
            sealed_payload::Body::Totp(TotpProof {
                code: "123456".into(),
            }),
            proof(sig),
            sealed_payload::Body::Offer(offer()),
        ]
    });
    let mut sf = totp("123456");
    failed_as(
        p.finish(&c.ke3, &c.sealed, Some(&mut sf)),
        FailureKind::Protocol,
    );
    assert!(!sf.used);
    assert_eq!(p.counter.get(), (1, 0));
}

#[test]
fn repeated_ke1_and_ke3_fail() {
    let mut p = connect(false);
    let ke1 = p.ctl.start_password(PASSWORD).unwrap();
    p.agent
        .on_ke1(p.now, &record(), &ke1, p.counter.begin())
        .unwrap();
    failed_as(
        p.agent.on_ke1(p.now, &record(), &ke1, p.counter.begin()),
        FailureKind::Protocol,
    );
    assert_eq!(p.counter.get(), (2, 0));

    let mut p = connect(false);
    let ke2 = p.ke1(PASSWORD);
    let c = p
        .ctl
        .on_ke2(&ke2, PASSWORD, &p.ctl_key, None, offer())
        .unwrap();
    p.agent.on_ke3(p.now, &c.ke3).unwrap();
    failed_as(p.agent.on_ke3(p.now, &c.ke3), FailureKind::Protocol);
    assert_eq!(p.counter.get(), (1, 0));
}

#[test]
fn nothing_is_accepted_after_authentication() {
    let (mut p, c) = authenticated_pair();
    assert_eq!(p.counter.get(), (1, 1));
    auth_failed(p.agent.on_ke3(p.now, &c.ke3));
    assert!(p.agent.on_sealed(p.now, NOW_S, &c.sealed[1], None).is_err());
    let ke1 = vec![0; 8];
    assert!(
        p.agent
            .on_ke1(p.now, &record(), &ke1, p.counter.begin())
            .is_err()
    );
    // The successful attempt stays withdrawn.
    assert_eq!(p.counter.get(), (2, 1));
}

#[test]
fn controller_rejects_tampered_repeated_or_late_ke2() {
    // Tampered.
    let mut p = connect(false);
    let mut ke2 = p.ke1(PASSWORD);
    ke2[10] ^= 1;
    failed_as(
        p.ctl.on_ke2(&ke2, PASSWORD, &p.ctl_key, None, offer()),
        FailureKind::Password,
    );
    // Failed is final: the genuine KE2 is refused too.
    let mut ke2_ok = ke2;
    ke2_ok[10] ^= 1;
    assert!(
        p.ctl
            .on_ke2(&ke2_ok, PASSWORD, &p.ctl_key, None, offer())
            .is_err()
    );

    // Repeated after success.
    let mut p = connect(false);
    let ke2 = p.ke1(PASSWORD);
    p.ctl
        .on_ke2(&ke2, PASSWORD, &p.ctl_key, None, offer())
        .unwrap();
    failed_as(
        p.ctl.on_ke2(&ke2, PASSWORD, &p.ctl_key, None, offer()),
        FailureKind::Protocol,
    );

    // Before KE1 was sent.
    let ctl_key = IdentityKey::generate().unwrap();
    let (mut ctl, _) =
        ControllerEstablish::new(&ctl_key.public_key(), DEVICE_ID, version()).unwrap();
    failed_as(
        ctl.on_ke2(&[0; 32], PASSWORD, &ctl_key, None, offer()),
        FailureKind::Protocol,
    );
}

#[test]
fn totp_code_survives_sealing() {
    // `seal` zeroizes the code after encoding it. The wipe itself cannot be
    // observed from outside; this checks it happens after encoding, so the
    // sealed plaintext still carries the code and A accepts it.
    let mut p = connect(true);
    let ke2 = p.ke1(PASSWORD);
    let c = p
        .ctl
        .on_ke2(&ke2, PASSWORD, &p.ctl_key, Some("123456"), offer())
        .unwrap();
    let mut sf = totp("123456");
    authenticated(p.finish(&c.ke3, &c.sealed, Some(&mut sf)));
    assert!(sf.used);
}

#[test]
fn debug_output_has_no_secrets() {
    let mut p = connect(false);
    let ke2 = p.ke1(PASSWORD);
    let c = p
        .ctl
        .on_ke2(&ke2, PASSWORD, &p.ctl_key, Some("654321"), offer())
        .unwrap();
    let text = format!("{:?} {:?} {:?}", p.agent, p.ctl, c);
    assert!(!text.contains("654321"));
    assert!(!text.contains("horse"));
}

// ---------------------------------------------------------------------------
// DEVICE (docs/stage2-trusted-devices-design.md §2, §10)
// ---------------------------------------------------------------------------

const TRUSTED: &[AuthMethod] = &[AuthMethod::AuthDevice, AuthMethod::AuthOpaque];

struct DevicePair {
    now: Instant,
    agent: AgentEstablish,
    ctl: ControllerEstablish,
    ctl_key: IdentityKey,
    counter: Counter,
}

/// Request (C offers `preferred`) → A accepts with `method` → C has the
/// accept, with the agent key pinned.
fn device_connect_with(
    ctl_key: IdentityKey,
    claimed_pk: &PublicKey,
    preferred: &[AuthMethod],
    method: AuthMethod,
    totp: bool,
) -> DevicePair {
    let now = Instant::now();
    let sid = SessionId::random().unwrap();
    let (mut ctl, req) =
        ControllerEstablish::with_preferred_auth(sid, claimed_pk, DEVICE_ID, version(), preferred);
    let incoming = IncomingRequest::parse(sid.as_bytes(), &req, PROTOCOL_MAJOR, DEVICE_ID).unwrap();
    let (agent, accept) = AgentEstablish::accept_with(
        now,
        &incoming,
        &agent_key().public_key(),
        version(),
        method,
        totp,
    )
    .unwrap();
    assert_eq!(agent.method(), method);
    let accepted = ctl
        .on_accept(&accept, Some(&agent_key().public_key()), PROTOCOL_MAJOR)
        .unwrap();
    assert_eq!(accepted.method, method);
    DevicePair {
        now,
        agent,
        ctl,
        ctl_key,
        counter: Counter::default(),
    }
}

fn device_connect() -> DevicePair {
    let key = IdentityKey::generate().unwrap();
    let pk = key.public_key();
    device_connect_with(key, &pk, TRUSTED, AuthMethod::AuthDevice, false)
}

impl DevicePair {
    /// DeviceAuth1 → DeviceAuth2 → C's result.
    fn run_until_auth3(&mut self) -> DeviceAuthenticated {
        let d1 = self.ctl.start_device().unwrap();
        let d2 = self
            .agent
            .on_device_auth1(self.now, &agent_key(), &d1, self.counter.begin())
            .unwrap();
        self.ctl
            .on_device_auth2(&d2, &self.ctl_key, offer())
            .unwrap()
    }

    /// Feeds DeviceAuth3 and the sealed offer to A, checked against
    /// `trusted`.
    fn finish(
        &mut self,
        trusted: &PublicKey,
        auth3: &[u8],
        sealed: &[Sealed],
    ) -> Result<AgentProgress> {
        self.agent.on_device_auth3(self.now, trusted, auth3)?;
        let mut last = Ok(AgentProgress::NeedMore);
        for s in sealed {
            last = self.agent.on_sealed(self.now, NOW_S, s, None);
            if last.is_err() {
                break;
            }
        }
        last
    }
}

#[test]
fn device_handshake_succeeds_without_password_or_proof() {
    let mut p = device_connect();
    let c = p.run_until_auth3();
    assert_eq!(c.agent_pk, agent_key().public_key());
    assert_eq!(
        c.sealed.len(),
        1,
        "only the Offer: no ControllerProof, no TOTP"
    );
    let trusted = p.ctl_key.public_key();
    let mut a = authenticated(p.finish(&trusted, &c.device_auth3, &c.sealed));
    assert_eq!(a.method, AuthMethod::AuthDevice);
    assert_eq!(a.controller_pk, trusted);
    assert_eq!(a.offer, offer());
    assert_eq!(p.counter.get(), (1, 1), "counted, then withdrawn");

    // The sealed channel works both ways.
    let answer = a
        .channel
        .seal(sealed_payload::Body::Answer(offer()))
        .unwrap();
    let mut ctl_channel = c.channel;
    assert_eq!(
        ctl_channel.open(&answer).unwrap(),
        sealed_payload::Body::Answer(offer())
    );
}

#[test]
fn device_takes_no_second_factor_even_with_totp_on() {
    let key = IdentityKey::generate().unwrap();
    let pk = key.public_key();
    let mut p = device_connect_with(key, &pk, TRUSTED, AuthMethod::AuthDevice, true);
    let c = p.run_until_auth3();
    authenticated(p.finish(&pk, &c.device_auth3, &c.sealed));
}

#[test]
fn agent_rejects_tampered_device_auth3() {
    for field in 0..2 {
        let mut p = device_connect();
        let c = p.run_until_auth3();
        let mut m = DeviceAuth3::decode(c.device_auth3.as_slice()).unwrap();
        if field == 0 {
            m.signature[5] ^= 1;
        } else {
            m.confirm_mac[0] ^= 1;
        }
        let trusted = p.ctl_key.public_key();
        failed_as(
            p.finish(&trusted, &m.encode_to_vec(), &c.sealed),
            FailureKind::Proof,
        );
        assert_eq!(p.counter.get(), (1, 0), "the failure stays counted");
        // Nothing is accepted afterwards.
        failed_as(
            p.agent.on_sealed(p.now, NOW_S, &c.sealed[0], None),
            FailureKind::Proof,
        );
    }
}

#[test]
fn relay_using_the_owners_key_cannot_sign() {
    // The relay names the trusted controller's key but holds another one.
    let owner = IdentityKey::generate().unwrap();
    let attacker = IdentityKey::generate().unwrap();
    let mut p = device_connect_with(
        attacker,
        &owner.public_key(),
        TRUSTED,
        AuthMethod::AuthDevice,
        false,
    );
    let c = p.run_until_auth3();
    failed_as(
        p.finish(&owner.public_key(), &c.device_auth3, &c.sealed),
        FailureKind::Proof,
    );
    assert_eq!(p.counter.get(), (1, 0));
}

#[test]
fn replayed_device_auth3_from_another_session_fails() {
    let key = IdentityKey::generate().unwrap();
    let pk = key.public_key();
    let mut first = device_connect_with(
        IdentityKey::from_secret_bytes(key.to_secret_bytes().as_slice()).unwrap(),
        &pk,
        TRUSTED,
        AuthMethod::AuthDevice,
        false,
    );
    let old = first.run_until_auth3();
    authenticated(first.finish(&pk, &old.device_auth3, &old.sealed));

    let mut second = device_connect_with(key, &pk, TRUSTED, AuthMethod::AuthDevice, false);
    let _ = second.run_until_auth3();
    failed_as(
        second
            .agent
            .on_device_auth3(second.now, &pk, &old.device_auth3),
        FailureKind::Proof,
    );
}

#[test]
fn controller_rejects_tampered_or_impostor_device_auth2() {
    for case in 0..4 {
        let mut p = device_connect();
        let d1 = p.ctl.start_device().unwrap();
        let d2 = p
            .agent
            .on_device_auth1(p.now, &agent_key(), &d1, p.counter.begin())
            .unwrap();
        let mut m = DeviceAuth2::decode(d2.as_slice()).unwrap();
        match case {
            0 => m.signature[0] ^= 1,
            1 => m.confirm_mac[3] ^= 1,
            2 => m.ephemeral_pk[1] ^= 1,
            _ => {
                // Signed by an agent key other than the pinned one.
                let other = IdentityKey::generate().unwrap();
                m.signature = rapport_crypto::identity::sign_transcript(
                    &other,
                    TranscriptSignature::DeviceAuthAgent,
                    &rapport_crypto::Transcript::new(p.ctl.session_id(), b"x", b"y")
                        .unwrap()
                        .hash(),
                )
                .to_bytes()
                .to_vec();
            }
        }
        failed_as(
            p.ctl
                .on_device_auth2(&m.encode_to_vec(), &p.ctl_key, offer()),
            FailureKind::Proof,
        );
    }
    // Malformed bytes.
    let mut p = device_connect();
    p.ctl.start_device().unwrap();
    let r = p.ctl.on_device_auth2(&[0xff, 0xff], &p.ctl_key, offer());
    assert!(matches!(r, Err(f) if f.code == ErrorCode::MalformedMessage));
}

#[test]
fn bad_controller_ephemeral_key_fails_and_stays_counted() {
    for e in [vec![0u8; 32], vec![1u8; 31], Vec::new()] {
        let mut p = device_connect();
        let d1 = DeviceAuth1 { ephemeral_pk: e }.encode_to_vec();
        failed_as(
            p.agent
                .on_device_auth1(p.now, &agent_key(), &d1, p.counter.begin()),
            FailureKind::Protocol,
        );
        assert_eq!(p.counter.get(), (1, 0));
    }
}

#[test]
fn relay_switching_the_method_fails() {
    // A chose DEVICE; the relay rewrites ConnectAccept to OPAQUE. C asks
    // for a password, but A expects DeviceAuth1 and the transcripts differ.
    let key = IdentityKey::generate().unwrap();
    let pk = key.public_key();
    let now = Instant::now();
    let sid = SessionId::random().unwrap();
    let (mut ctl, req) =
        ControllerEstablish::with_preferred_auth(sid, &pk, DEVICE_ID, version(), TRUSTED);
    let incoming = IncomingRequest::parse(sid.as_bytes(), &req, PROTOCOL_MAJOR, DEVICE_ID).unwrap();
    let (mut agent, accept) = AgentEstablish::accept_with(
        now,
        &incoming,
        &agent_key().public_key(),
        version(),
        AuthMethod::AuthDevice,
        false,
    )
    .unwrap();
    let mut forged = ConnectAccept::decode(accept.as_slice()).unwrap();
    forged.auth_method = AuthMethod::AuthOpaque.into();
    ctl.on_accept(
        &forged.encode_to_vec(),
        Some(&agent_key().public_key()),
        PROTOCOL_MAJOR,
    )
    .unwrap();
    let ke1 = ctl.start_password(PASSWORD).unwrap();
    failed_as(
        agent.on_ke1(now, &record(), &ke1, Counter::default().begin()),
        FailureKind::Protocol,
    );

    // A chose OPAQUE; the relay rewrites it to DEVICE.
    let (mut ctl, req) =
        ControllerEstablish::with_preferred_auth(sid, &pk, DEVICE_ID, version(), TRUSTED);
    let incoming = IncomingRequest::parse(sid.as_bytes(), &req, PROTOCOL_MAJOR, DEVICE_ID).unwrap();
    let (mut agent, accept) =
        AgentEstablish::accept(now, &incoming, &agent_key().public_key(), version(), false)
            .unwrap();
    let mut forged = ConnectAccept::decode(accept.as_slice()).unwrap();
    forged.auth_method = AuthMethod::AuthDevice.into();
    ctl.on_accept(
        &forged.encode_to_vec(),
        Some(&agent_key().public_key()),
        PROTOCOL_MAJOR,
    )
    .unwrap();
    let d1 = ctl.start_device().unwrap();
    failed_as(
        agent.on_device_auth1(now, &agent_key(), &d1, Counter::default().begin()),
        FailureKind::Protocol,
    );
}

#[test]
fn controller_refuses_methods_it_did_not_offer_or_cannot_check() {
    let key = IdentityKey::generate().unwrap();
    let accept = |method: AuthMethod| {
        ConnectAccept {
            agent_pk: agent_key().public_key().to_bytes().to_vec(),
            version: Some(version()),
            auth_method: method.into(),
        }
        .encode_to_vec()
    };
    let pinned = agent_key().public_key();
    // Offered OPAQUE only; the agent picks DEVICE.
    let (mut ctl, _) = ControllerEstablish::new(&key.public_key(), DEVICE_ID, version()).unwrap();
    let r = ctl.on_accept(
        &accept(AuthMethod::AuthDevice),
        Some(&pinned),
        PROTOCOL_MAJOR,
    );
    assert!(
        matches!(r, Err(ControllerFailure::Other(f)) if f.code == ErrorCode::AuthMethodUnavailable)
    );
    // DEVICE offered, but nothing pinned to check the agent's signature.
    let sid = SessionId::random().unwrap();
    let (mut ctl, _) = ControllerEstablish::with_preferred_auth(
        sid,
        &key.public_key(),
        DEVICE_ID,
        version(),
        TRUSTED,
    );
    let r = ctl.on_accept(&accept(AuthMethod::AuthDevice), None, PROTOCOL_MAJOR);
    assert!(
        matches!(r, Err(ControllerFailure::Other(f)) if f.code == ErrorCode::AuthMethodUnavailable)
    );
    // SPAKE2 is not implemented.
    let (mut ctl, _) = ControllerEstablish::with_preferred_auth(
        sid,
        &key.public_key(),
        DEVICE_ID,
        version(),
        TRUSTED,
    );
    let r = ctl.on_accept(
        &accept(AuthMethod::AuthSpake2),
        Some(&pinned),
        PROTOCOL_MAJOR,
    );
    assert!(
        matches!(r, Err(ControllerFailure::Other(f)) if f.code == ErrorCode::AuthMethodUnavailable)
    );
}

#[test]
fn agent_refuses_device_to_a_controller_that_did_not_offer_it() {
    let key = IdentityKey::generate().unwrap();
    let (ctl, req) = ControllerEstablish::new(&key.public_key(), DEVICE_ID, version()).unwrap();
    let incoming =
        IncomingRequest::parse(ctl.session_id().as_bytes(), &req, PROTOCOL_MAJOR, DEVICE_ID)
            .unwrap();
    let r = AgentEstablish::accept_with(
        Instant::now(),
        &incoming,
        &agent_key().public_key(),
        version(),
        AuthMethod::AuthDevice,
        false,
    );
    assert!(matches!(r, Err(f) if f.code == ErrorCode::AuthMethodUnavailable));
    // An empty list accepts OPAQUE but not DEVICE (protocol §6.3 rule 2).
    let sid = SessionId::random().unwrap();
    let (_, req) =
        ControllerEstablish::with_preferred_auth(sid, &key.public_key(), DEVICE_ID, version(), &[]);
    let empty = IncomingRequest::parse(sid.as_bytes(), &req, PROTOCOL_MAJOR, DEVICE_ID).unwrap();
    let r = AgentEstablish::accept_with(
        Instant::now(),
        &empty,
        &agent_key().public_key(),
        version(),
        AuthMethod::AuthDevice,
        false,
    );
    assert!(matches!(r, Err(f) if f.code == ErrorCode::AuthMethodUnavailable));
    AgentEstablish::accept(
        Instant::now(),
        &empty,
        &agent_key().public_key(),
        version(),
        false,
    )
    .unwrap();
    // SPAKE2 is not implemented on A either: a local error.
    let r = AgentEstablish::accept_with(
        Instant::now(),
        &incoming,
        &agent_key().public_key(),
        version(),
        AuthMethod::AuthSpake2,
        false,
    );
    assert!(matches!(r, Err(f) if f.kind == FailureKind::Local));
}

#[test]
fn device_messages_out_of_order_fail() {
    // DeviceAuth3 before DeviceAuth1.
    let mut p = device_connect();
    let pk = p.ctl_key.public_key();
    failed_as(
        p.agent.on_device_auth3(p.now, &pk, &[]),
        FailureKind::Protocol,
    );

    // Sealed before DeviceAuth3; DeviceAuth1 twice.
    let mut p = device_connect();
    let c = p.run_until_auth3();
    failed_as(
        p.agent.on_sealed(p.now, NOW_S, &c.sealed[0], None),
        FailureKind::Protocol,
    );
    let mut p = device_connect();
    let d1 = p.ctl.start_device().unwrap();
    p.agent
        .on_device_auth1(p.now, &agent_key(), &d1, p.counter.begin())
        .unwrap();
    failed_as(
        p.agent
            .on_device_auth1(p.now, &agent_key(), &d1, p.counter.begin()),
        FailureKind::Protocol,
    );

    // C: password when DEVICE was accepted, DEVICE when OPAQUE was.
    let mut p = device_connect();
    auth_failed(p.ctl.start_password(PASSWORD));
    let mut p = connect(false);
    auth_failed(p.ctl.start_device());
}

#[test]
fn device_times_out() {
    let mut p = device_connect();
    let d1 = p.ctl.start_device().unwrap();
    failed_as(
        p.agent
            .on_device_auth1(p.now + AUTH_TIMEOUT, &agent_key(), &d1, p.counter.begin()),
        FailureKind::Timeout,
    );
}

#[test]
fn local_key_mismatches_are_local_faults() {
    // A passes a device key other than the one in ConnectAccept.
    let mut p = device_connect();
    let d1 = p.ctl.start_device().unwrap();
    let other = IdentityKey::generate().unwrap();
    let f = p
        .agent
        .on_device_auth1(p.now, &other, &d1, p.counter.begin())
        .unwrap_err();
    assert_eq!((f.code, f.kind), (ErrorCode::Internal, FailureKind::Local));

    // A passes a trusted key other than the request's.
    let mut p = device_connect();
    let c = p.run_until_auth3();
    let f = p
        .agent
        .on_device_auth3(p.now, &other.public_key(), &c.device_auth3)
        .unwrap_err();
    assert_eq!((f.code, f.kind), (ErrorCode::Internal, FailureKind::Local));
}
