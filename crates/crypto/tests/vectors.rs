//! Checks the crate against fixed vectors produced by an independent Python
//! implementation of the specification (`tests/vectors/generate.py`).

use rapport_crypto::identity::{
    self, IdentityKey, PublicKey, Signature, TranscriptSignature, sign_login, sign_register,
    sign_transcript,
};
use rapport_crypto::{Role, SessionId, SessionKeys, Transcript, TranscriptHash};
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    transcript: Vec<TranscriptCase>,
    key_schedule: Vec<ScheduleCase>,
    sealed: Vec<SealedCase>,
    signatures: Vec<SignatureCase>,
}

#[derive(Deserialize)]
struct TranscriptCase {
    session_id: String,
    connect_request: String,
    connect_accept: String,
    messages: Vec<String>,
    th0: String,
    th: String,
}

#[derive(Deserialize)]
struct ScheduleCase {
    transcript: usize,
    k: String,
    k_export: String,
    confirm_c: String,
    confirm_a: String,
}

#[derive(Deserialize)]
struct SealedCase {
    transcript: usize,
    k: String,
    direction: String,
    plaintexts: Vec<String>,
    ciphertexts: Vec<String>,
}

#[derive(Deserialize)]
struct SignatureCase {
    transcript: usize,
    seed: String,
    server_nonce: String,
    device_id: String,
    public_key: String,
    register: String,
    login: String,
    device_auth_agent: String,
    device_auth_controller: String,
    controller_possession: String,
    controller_list_body: String,
    controller_list: String,
}

fn load() -> Vectors {
    serde_json::from_str(include_str!("vectors/vectors.json")).expect("vectors.json parses")
}

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).expect("valid hex in vectors.json")
}

impl TranscriptCase {
    fn session_id(&self) -> SessionId {
        SessionId::from_bytes(&h(&self.session_id)).expect("16-byte session id")
    }

    /// Returns TH0 and the transcript after every message.
    fn run(&self) -> (TranscriptHash, Transcript) {
        let mut t = Transcript::new(
            &self.session_id(),
            &h(&self.connect_request),
            &h(&self.connect_accept),
        )
        .expect("transcript inputs fit");
        let th0 = t.hash();
        for m in &self.messages {
            t.absorb(&h(m)).expect("message fits");
        }
        (th0, t)
    }
}

#[test]
fn has_at_least_three_cases_each() {
    let v = load();
    assert!(v.transcript.len() >= 3);
    assert!(v.key_schedule.len() >= 3);
    assert!(v.sealed.len() >= 3);
    assert!(v.signatures.len() >= 3);
}

#[test]
fn transcript_vectors() {
    for (i, c) in load().transcript.iter().enumerate() {
        let (th0, t) = c.run();
        let th = t.hash();
        assert_eq!(th0.as_bytes().as_slice(), h(&c.th0), "case {i} TH0");
        assert_eq!(th.as_bytes().as_slice(), h(&c.th), "case {i} TH");
    }
}

#[test]
fn key_schedule_vectors() {
    let v = load();
    for (i, c) in v.key_schedule.iter().enumerate() {
        let (_, t) = v.transcript[c.transcript].run();
        let keys = SessionKeys::derive(&h(&c.k), &t).expect("valid secret");
        assert_eq!(
            keys.confirmation(Role::Controller).as_slice(),
            h(&c.confirm_c),
            "case {i} confirm_c"
        );
        assert_eq!(
            keys.confirmation(Role::Agent).as_slice(),
            h(&c.confirm_a),
            "case {i} confirm_a"
        );
        keys.verify_confirmation(Role::Controller, &h(&c.confirm_c))
            .expect("controller confirmation verifies");
        keys.verify_confirmation(Role::Agent, &h(&c.confirm_a))
            .expect("agent confirmation verifies");
        assert_eq!(
            keys.exporter_key().as_slice(),
            h(&c.k_export),
            "case {i} k_export"
        );
    }
}

#[test]
fn sealed_vectors() {
    let v = load();
    for (i, c) in v.sealed.iter().enumerate() {
        let tc = &v.transcript[c.transcript];
        let (_, t) = tc.run();
        let (sender, receiver) = match c.direction.as_str() {
            "c2a" => (Role::Controller, Role::Agent),
            "a2c" => (Role::Agent, Role::Controller),
            other => panic!("unknown direction {other}"),
        };
        let (mut sealer, _) = SessionKeys::derive(&h(&c.k), &t)
            .expect("valid secret")
            .into_channel(sender);
        let (_, mut opener) = SessionKeys::derive(&h(&c.k), &t)
            .expect("valid secret")
            .into_channel(receiver);
        for (seq, (p, ct)) in c.plaintexts.iter().zip(&c.ciphertexts).enumerate() {
            let m = sealer.seal(&h(p)).expect("seal");
            assert_eq!(m.seq, seq as u64, "case {i} seq");
            assert_eq!(m.ciphertext, h(ct), "case {i} message {seq} ciphertext");
            let opened = opener.open(m.seq, &h(ct)).expect("open");
            assert_eq!(opened.as_slice(), h(p), "case {i} message {seq} plaintext");
        }
    }
}

#[test]
fn signature_vectors() {
    let v = load();
    for (i, c) in v.signatures.iter().enumerate() {
        let (_, t) = v.transcript[c.transcript].run();
        let th = t.hash();
        let key = IdentityKey::from_secret_bytes(&h(&c.seed)).expect("32-byte seed");
        let pk = key.public_key();
        assert_eq!(
            pk.to_bytes().as_slice(),
            h(&c.public_key),
            "case {i} public key"
        );
        assert_eq!(
            PublicKey::from_bytes(&h(&c.public_key)).expect("valid key"),
            pk
        );

        let nonce = h(&c.server_nonce);
        let sig = |s: &str| Signature::from_bytes(&h(s)).expect("64-byte signature");

        assert_eq!(
            sign_register(&key, &nonce).expect("sign"),
            sig(&c.register),
            "case {i} register"
        );
        identity::verify_register(&pk, &nonce, &sig(&c.register)).expect("register verifies");

        assert_eq!(
            sign_login(&key, &nonce, &c.device_id).expect("sign"),
            sig(&c.login),
            "case {i} login"
        );
        identity::verify_login(&pk, &nonce, &c.device_id, &sig(&c.login)).expect("login verifies");

        for (purpose, expected) in [
            (TranscriptSignature::DeviceAuthAgent, &c.device_auth_agent),
            (
                TranscriptSignature::DeviceAuthController,
                &c.device_auth_controller,
            ),
            (
                TranscriptSignature::ControllerPossession,
                &c.controller_possession,
            ),
        ] {
            assert_eq!(
                sign_transcript(&key, purpose, &th),
                sig(expected),
                "case {i} {purpose:?}"
            );
            identity::verify_transcript(&pk, purpose, &th, &sig(expected)).expect("verifies");
        }

        let body = h(&c.controller_list_body);
        assert_eq!(
            identity::sign_controller_list(&key, &body).expect("sign"),
            sig(&c.controller_list),
            "case {i} controller list"
        );
        identity::verify_controller_list(&pk, &body, &sig(&c.controller_list))
            .expect("controller list verifies");
    }
}
