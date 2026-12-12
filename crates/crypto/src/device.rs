//! DEVICE authentication (`docs/protocol.md` §6.3.3,
//! `docs/stage2-trusted-devices-design.md` §2): SIGMA-I with Ed25519 identity
//! signatures over an ephemeral X25519 exchange.
//!
//! ```text
//! C → A: DeviceAuth1{ eC }
//! A → C: DeviceAuth2{ eA, sigA, macA }   sigA = Sign(agent_sk, "rapport/v1/device-auth/A" ‖ TH)
//! C → A: DeviceAuth3{ sigC, macC }       sigC = Sign(controller_sk, "rapport/v1/device-auth/C" ‖ TH)
//! K = X25519(eC, eA); TH = TH0 + eC + eA (§7.1); keys from K and TH (§7.2)
//! ```
//!
//! Each side verifies the other's signature with a key from **local** state:
//! C with the `agent_pk` pinned in its address book, A with the
//! `controller_pk` stored in its trusted-device list. Never pass a key that
//! only arrived from the signaling server.
//!
//! Ephemeral secrets are used once (the types are consumed) and zeroized on
//! drop. A non-contributory exchange (the peer sent a small-order point) is
//! rejected. Every failure caused by the peer's message is
//! [`CryptoError::AuthFailed`], deliberately unspecific.

use std::fmt;

use std::convert::Infallible;

use rand_core::{TryCryptoRng, TryRng};
#[cfg(test)]
use x25519_dalek::StaticSecret;
use x25519_dalek::{EphemeralSecret, PublicKey as XPublicKey, SharedSecret};

use crate::error::{CryptoError, Result};
use crate::identity::{
    IdentityKey, PublicKey, Signature, TranscriptSignature, sign_transcript, verify_transcript,
};
use crate::schedule::{CONFIRMATION_LEN, Role, SessionKeys};
use crate::transcript::Transcript;

/// Length of an X25519 public key (`DeviceAuth1/2.ephemeral_pk`).
pub const EPHEMERAL_PK_LEN: usize = 32;

/// A single-use X25519 secret, consumed by [`Ephemeral::agree`]. Both
/// variants are zeroized on drop; `Fixed` exists only in tests (vectors).
enum Ephemeral {
    Fresh(EphemeralSecret),
    #[cfg(test)]
    Fixed(StaticSecret),
}

/// The OS RNG for `EphemeralSecret::random_from_rng`, which takes an
/// infallible RNG: a failure is remembered (and the output zeroed) so the
/// caller can return [`CryptoError::Rng`] instead of panicking.
struct OsRng {
    failed: bool,
}

impl TryRng for OsRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Infallible> {
        if getrandom::fill(dst).is_err() {
            self.failed = true;
            dst.fill(0);
        }
        Ok(())
    }
}

impl TryCryptoRng for OsRng {}

impl Ephemeral {
    fn generate() -> Result<Self> {
        let mut rng = OsRng { failed: false };
        let secret = EphemeralSecret::random_from_rng(&mut rng);
        if rng.failed {
            return Err(CryptoError::Rng);
        }
        Ok(Self::Fresh(secret))
    }

    fn public(&self) -> [u8; EPHEMERAL_PK_LEN] {
        match self {
            Self::Fresh(s) => XPublicKey::from(s).to_bytes(),
            #[cfg(test)]
            Self::Fixed(s) => XPublicKey::from(s).to_bytes(),
        }
    }

    /// The shared secret with `peer` (zeroized on drop; never copied out).
    /// Peer-caused failures are `AuthFailed`.
    fn agree(self, peer: &[u8]) -> Result<SharedSecret> {
        let peer: [u8; EPHEMERAL_PK_LEN] = peer.try_into().map_err(|_| CryptoError::AuthFailed)?;
        let peer = XPublicKey::from(peer);
        let shared = match self {
            Self::Fresh(s) => s.diffie_hellman(&peer),
            #[cfg(test)]
            Self::Fixed(s) => s.diffie_hellman(&peer),
        };
        if !shared.was_contributory() {
            return Err(CryptoError::AuthFailed);
        }
        Ok(shared)
    }
}

/// What A sends in `DeviceAuth2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentDeviceReply {
    pub ephemeral_pk: [u8; EPHEMERAL_PK_LEN],
    pub signature: Signature,
    pub confirm_mac: [u8; CONFIRMATION_LEN],
}

/// What C sends in `DeviceAuth3`, and the session keys.
pub struct ControllerDeviceFinish {
    pub signature: Signature,
    pub confirm_mac: [u8; CONFIRMATION_LEN],
    pub keys: SessionKeys,
}

impl fmt::Debug for ControllerDeviceFinish {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControllerDeviceFinish")
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

/// C's side, between sending `DeviceAuth1` and receiving `DeviceAuth2`.
pub struct ControllerDeviceAuth {
    ephemeral: Ephemeral,
    transcript: Transcript,
}

impl ControllerDeviceAuth {
    /// Starts DEVICE authentication. `transcript` must be at `TH0`. Returns
    /// the state and `eC` for `DeviceAuth1`; `eC` is already in the
    /// transcript.
    pub fn start(transcript: Transcript) -> Result<(Self, [u8; EPHEMERAL_PK_LEN])> {
        Self::start_with(Ephemeral::generate()?, transcript)
    }

    fn start_with(
        ephemeral: Ephemeral,
        mut transcript: Transcript,
    ) -> Result<(Self, [u8; EPHEMERAL_PK_LEN])> {
        transcript.require_th0()?;
        let e_c = ephemeral.public();
        transcript.absorb(&e_c)?;
        Ok((
            Self {
                ephemeral,
                transcript,
            },
            e_c,
        ))
    }

    /// Processes `DeviceAuth2`. `pinned_agent_pk` is the agent key from the
    /// address book (§2.4), never the one in `ConnectAccept` alone. Returns
    /// C's signature and confirmation for `DeviceAuth3`, and the keys.
    pub fn finish(
        self,
        controller_key: &IdentityKey,
        pinned_agent_pk: &PublicKey,
        agent_ephemeral_pk: &[u8],
        agent_signature: &[u8],
        agent_confirm: &[u8],
    ) -> Result<ControllerDeviceFinish> {
        if agent_ephemeral_pk.len() != EPHEMERAL_PK_LEN {
            return Err(CryptoError::AuthFailed);
        }
        let mut transcript = self.transcript;
        transcript.absorb(agent_ephemeral_pk)?;
        let k = self.ephemeral.agree(agent_ephemeral_pk)?;
        let keys = SessionKeys::derive(k.as_bytes(), &transcript).map_err(peer_fault)?;
        let th = keys.transcript_hash();
        let sig = Signature::from_bytes(agent_signature).map_err(|_| CryptoError::AuthFailed)?;
        verify_transcript(
            pinned_agent_pk,
            TranscriptSignature::DeviceAuthAgent,
            &th,
            &sig,
        )
        .map_err(|_| CryptoError::AuthFailed)?;
        keys.verify_confirmation(Role::Agent, agent_confirm)
            .map_err(|_| CryptoError::AuthFailed)?;
        Ok(ControllerDeviceFinish {
            signature: sign_transcript(
                controller_key,
                TranscriptSignature::DeviceAuthController,
                &th,
            ),
            confirm_mac: keys.confirmation(Role::Controller),
            keys,
        })
    }
}

impl fmt::Debug for ControllerDeviceAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ControllerDeviceAuth([REDACTED])")
    }
}

/// A's side, between sending `DeviceAuth2` and receiving `DeviceAuth3`.
pub struct AgentDeviceAuth {
    keys: SessionKeys,
}

impl AgentDeviceAuth {
    /// Answers `DeviceAuth1`. `transcript` must be at `TH0`. Returns the
    /// state and the `DeviceAuth2` contents; `eC` and `eA` are in the
    /// transcript.
    ///
    /// **Count one failed attempt before calling this**, as for OPAQUE
    /// (`docs/protocol.md` §6.7); withdraw it once everything has passed.
    ///
    /// Errors: [`CryptoError::AuthFailed`] for a bad `eC`;
    /// [`CryptoError::TranscriptNotAtStart`] and [`CryptoError::Rng`] are
    /// local faults.
    pub fn respond(
        agent_key: &IdentityKey,
        transcript: Transcript,
        controller_ephemeral_pk: &[u8],
    ) -> Result<(Self, AgentDeviceReply)> {
        Self::respond_with(
            Ephemeral::generate()?,
            agent_key,
            transcript,
            controller_ephemeral_pk,
        )
    }

    fn respond_with(
        ephemeral: Ephemeral,
        agent_key: &IdentityKey,
        mut transcript: Transcript,
        controller_ephemeral_pk: &[u8],
    ) -> Result<(Self, AgentDeviceReply)> {
        transcript.require_th0()?;
        if controller_ephemeral_pk.len() != EPHEMERAL_PK_LEN {
            return Err(CryptoError::AuthFailed);
        }
        let e_a = ephemeral.public();
        transcript.absorb(controller_ephemeral_pk)?;
        transcript.absorb(&e_a)?;
        let k = ephemeral.agree(controller_ephemeral_pk)?;
        let keys = SessionKeys::derive(k.as_bytes(), &transcript).map_err(peer_fault)?;
        let th = keys.transcript_hash();
        let reply = AgentDeviceReply {
            ephemeral_pk: e_a,
            signature: sign_transcript(agent_key, TranscriptSignature::DeviceAuthAgent, &th),
            confirm_mac: keys.confirmation(Role::Agent),
        };
        Ok((Self { keys }, reply))
    }

    /// Checks `DeviceAuth3`. `trusted_controller_pk` must come from A's own
    /// trusted-device list. Every error is [`CryptoError::AuthFailed`].
    pub fn finish(
        self,
        trusted_controller_pk: &PublicKey,
        controller_signature: &[u8],
        controller_confirm: &[u8],
    ) -> Result<SessionKeys> {
        let th = self.keys.transcript_hash();
        let sig =
            Signature::from_bytes(controller_signature).map_err(|_| CryptoError::AuthFailed)?;
        verify_transcript(
            trusted_controller_pk,
            TranscriptSignature::DeviceAuthController,
            &th,
            &sig,
        )
        .map_err(|_| CryptoError::AuthFailed)?;
        self.keys
            .verify_confirmation(Role::Controller, controller_confirm)
            .map_err(|_| CryptoError::AuthFailed)?;
        Ok(self.keys)
    }
}

impl fmt::Debug for AgentDeviceAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AgentDeviceAuth([REDACTED])")
    }
}

/// `SessionKeys::derive` rejects an all-zero `K`; with X25519 that can only
/// come from the peer (already caught by `was_contributory`, kept as a
/// second line).
fn peer_fault(e: CryptoError) -> CryptoError {
    match e {
        CryptoError::WeakSharedSecret | CryptoError::BadLength { .. } => CryptoError::AuthFailed,
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;
    use crate::session_id::SessionId;

    fn transcript(tag: &[u8]) -> Transcript {
        let sid = SessionId::from_bytes(&[7u8; 16]).expect("16 bytes");
        Transcript::new(&sid, tag, b"accept").expect("short input")
    }

    struct Run {
        agent: IdentityKey,
        controller: IdentityKey,
        c: ControllerDeviceAuth,
        e_c: [u8; 32],
    }

    fn start() -> Run {
        let (c, e_c) = ControllerDeviceAuth::start(transcript(b"req")).expect("start");
        Run {
            agent: IdentityKey::generate().expect("rng"),
            controller: IdentityKey::generate().expect("rng"),
            c,
            e_c,
        }
    }

    #[test]
    fn handshake_agrees_on_keys() -> Result<()> {
        let r = start();
        let (a, reply) = AgentDeviceAuth::respond(&r.agent, transcript(b"req"), &r.e_c)?;
        let fin = r.c.finish(
            &r.controller,
            &r.agent.public_key(),
            &reply.ephemeral_pk,
            &reply.signature.to_bytes(),
            &reply.confirm_mac,
        )?;
        let a_keys = a.finish(
            &r.controller.public_key(),
            &fin.signature.to_bytes(),
            &fin.confirm_mac,
        )?;
        assert_eq!(a_keys.transcript_hash(), fin.keys.transcript_hash());
        assert_eq!(*a_keys.exporter_key(), *fin.keys.exporter_key());
        Ok(())
    }

    #[test]
    fn controller_rejects_wrong_or_tampered_agent() -> Result<()> {
        // Signed by another key than the pinned one (a swapped agent_pk).
        let r = start();
        let impostor = IdentityKey::generate()?;
        let (_, reply) = AgentDeviceAuth::respond(&impostor, transcript(b"req"), &r.e_c)?;
        let res = r.c.finish(
            &r.controller,
            &r.agent.public_key(),
            &reply.ephemeral_pk,
            &reply.signature.to_bytes(),
            &reply.confirm_mac,
        );
        assert_eq!(res.map(|_| ()), Err(CryptoError::AuthFailed));

        // Each field flipped in turn.
        for field in 0..3 {
            let r = start();
            let (_, reply) = AgentDeviceAuth::respond(&r.agent, transcript(b"req"), &r.e_c)?;
            let mut e = reply.ephemeral_pk;
            let mut s = reply.signature.to_bytes();
            let mut m = reply.confirm_mac;
            match field {
                0 => e[3] ^= 1,
                1 => s[10] ^= 1,
                _ => m[0] ^= 1,
            }
            let res = r.c.finish(&r.controller, &r.agent.public_key(), &e, &s, &m);
            assert_eq!(
                res.map(|_| ()),
                Err(CryptoError::AuthFailed),
                "field {field}"
            );
        }
        Ok(())
    }

    #[test]
    fn agent_rejects_untrusted_or_tampered_controller() -> Result<()> {
        for case in 0..4 {
            let r = start();
            let (a, reply) = AgentDeviceAuth::respond(&r.agent, transcript(b"req"), &r.e_c)?;
            let fin = r.c.finish(
                &r.controller,
                &r.agent.public_key(),
                &reply.ephemeral_pk,
                &reply.signature.to_bytes(),
                &reply.confirm_mac,
            )?;
            let mut sig = fin.signature.to_bytes().to_vec();
            let mut mac = fin.confirm_mac.to_vec();
            let mut trusted = r.controller.public_key();
            match case {
                0 => trusted = IdentityKey::generate()?.public_key(),
                1 => sig[0] ^= 1,
                2 => mac[31] ^= 1,
                _ => sig.truncate(63),
            }
            assert_eq!(
                a.finish(&trusted, &sig, &mac).map(|_| ()),
                Err(CryptoError::AuthFailed),
                "case {case}"
            );
        }
        Ok(())
    }

    #[test]
    fn reflected_agent_signature_does_not_verify_as_controller() -> Result<()> {
        // The same key on both sides: sigA must not pass as sigC.
        let r = start();
        let (a, reply) = AgentDeviceAuth::respond(&r.agent, transcript(b"req"), &r.e_c)?;
        let res = a.finish(
            &r.agent.public_key(),
            &reply.signature.to_bytes(),
            &reply.confirm_mac,
        );
        assert_eq!(res.map(|_| ()), Err(CryptoError::AuthFailed));
        Ok(())
    }

    #[test]
    fn transcripts_must_match() -> Result<()> {
        // A different TH0 (e.g. a relay changed ConnectAccept's auth_method).
        let r = start();
        let (_, reply) = AgentDeviceAuth::respond(&r.agent, transcript(b"other"), &r.e_c)?;
        let res = r.c.finish(
            &r.controller,
            &r.agent.public_key(),
            &reply.ephemeral_pk,
            &reply.signature.to_bytes(),
            &reply.confirm_mac,
        );
        assert_eq!(res.map(|_| ()), Err(CryptoError::AuthFailed));
        Ok(())
    }

    #[test]
    fn rejects_small_order_and_malformed_points() -> Result<()> {
        let agent = IdentityKey::generate()?;
        // Identity and a point of order 8 on Curve25519.
        let small = [
            [0u8; 32],
            {
                let mut p = [0u8; 32];
                p[0] = 1;
                p
            },
            hex32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        ];
        for p in small {
            assert_eq!(
                AgentDeviceAuth::respond(&agent, transcript(b"req"), &p).map(|_| ()),
                Err(CryptoError::AuthFailed)
            );
            let r = start();
            let res =
                r.c.finish(&r.controller, &agent.public_key(), &p, &[0; 64], &[0; 32]);
            assert_eq!(res.map(|_| ()), Err(CryptoError::AuthFailed));
        }
        for len in [0, 31, 33] {
            assert_eq!(
                AgentDeviceAuth::respond(&agent, transcript(b"req"), &vec![9; len]).map(|_| ()),
                Err(CryptoError::AuthFailed)
            );
        }
        Ok(())
    }

    #[test]
    fn transcript_must_start_at_th0() -> Result<()> {
        let mut t = transcript(b"req");
        t.absorb(b"x")?;
        assert_eq!(
            ControllerDeviceAuth::start(t.clone()).map(|_| ()),
            Err(CryptoError::TranscriptNotAtStart)
        );
        let agent = IdentityKey::generate()?;
        assert_eq!(
            AgentDeviceAuth::respond(&agent, t, &[9; 32]).map(|_| ()),
            Err(CryptoError::TranscriptNotAtStart)
        );
        Ok(())
    }

    #[test]
    fn debug_redacts() {
        let r = start();
        assert_eq!(format!("{:?}", r.c), "ControllerDeviceAuth([REDACTED])");
    }

    fn hex32(s: &str) -> [u8; 32] {
        let v = h(s);
        v.try_into().expect("32 bytes")
    }

    fn h(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    // Fixed vectors from the independent Python implementation
    // (`tests/vectors/generate.py`); here because the ephemeral secrets can
    // only be fixed from inside the crate.
    #[derive(Deserialize)]
    struct Vectors {
        device_auth: Vec<DeviceCase>,
    }

    #[derive(Deserialize)]
    struct DeviceCase {
        session_id: String,
        connect_request: String,
        connect_accept: String,
        controller_ephemeral_secret: String,
        agent_ephemeral_secret: String,
        agent_seed: String,
        controller_seed: String,
        controller_ephemeral_pk: String,
        agent_ephemeral_pk: String,
        k: String,
        th: String,
        agent_signature: String,
        agent_confirm: String,
        controller_signature: String,
        controller_confirm: String,
        offer: String,
        sealed_offer: String,
    }

    #[test]
    fn device_auth_vectors() -> Result<()> {
        let v: Vectors = serde_json::from_str(include_str!("../tests/vectors/vectors.json"))
            .expect("vectors.json parses");
        // security.md §10.2: at least three cases.
        assert!(v.device_auth.len() >= 3);
        for (i, c) in v.device_auth.iter().enumerate() {
            let sid = SessionId::from_bytes(&h(&c.session_id))?;
            let t = || {
                Transcript::new(&sid, &h(&c.connect_request), &h(&c.connect_accept))
                    .expect("inputs fit")
            };
            let agent = IdentityKey::from_secret_bytes(&h(&c.agent_seed))?;
            let controller = IdentityKey::from_secret_bytes(&h(&c.controller_seed))?;
            let eph = |s: &str| Ephemeral::Fixed(StaticSecret::from(hex32(s)));

            let (cs, e_c) =
                ControllerDeviceAuth::start_with(eph(&c.controller_ephemeral_secret), t())?;
            assert_eq!(e_c.to_vec(), h(&c.controller_ephemeral_pk), "case {i} eC");
            let (a, reply) =
                AgentDeviceAuth::respond_with(eph(&c.agent_ephemeral_secret), &agent, t(), &e_c)?;
            assert_eq!(
                reply.ephemeral_pk.to_vec(),
                h(&c.agent_ephemeral_pk),
                "case {i} eA"
            );
            // K from both sides' secrets (`agree` is what finish/respond use).
            let k_c = eph(&c.controller_ephemeral_secret).agree(&reply.ephemeral_pk)?;
            let k_a = eph(&c.agent_ephemeral_secret).agree(&e_c)?;
            assert_eq!(k_c.as_bytes().to_vec(), h(&c.k), "case {i} K (C)");
            assert_eq!(k_a.as_bytes().to_vec(), h(&c.k), "case {i} K (A)");
            assert_eq!(
                reply.signature.to_bytes().to_vec(),
                h(&c.agent_signature),
                "case {i} sigA"
            );
            assert_eq!(
                reply.confirm_mac.to_vec(),
                h(&c.agent_confirm),
                "case {i} macA"
            );

            let fin = cs.finish(
                &controller,
                &agent.public_key(),
                &reply.ephemeral_pk,
                &reply.signature.to_bytes(),
                &reply.confirm_mac,
            )?;
            assert_eq!(
                fin.keys.transcript_hash().as_bytes().to_vec(),
                h(&c.th),
                "case {i} TH"
            );
            assert_eq!(
                fin.signature.to_bytes().to_vec(),
                h(&c.controller_signature),
                "case {i} sigC"
            );
            assert_eq!(
                fin.confirm_mac.to_vec(),
                h(&c.controller_confirm),
                "case {i} macC"
            );

            let a_keys = a.finish(
                &controller.public_key(),
                &fin.signature.to_bytes(),
                &fin.confirm_mac,
            )?;
            let (mut sealer, _) = fin.keys.into_channel(Role::Controller);
            let sealed = sealer.seal(&h(&c.offer))?;
            assert_eq!(sealed.seq, 0);
            assert_eq!(
                sealed.ciphertext,
                h(&c.sealed_offer),
                "case {i} sealed offer"
            );
            let (_, mut opener) = a_keys.into_channel(Role::Agent);
            assert_eq!(*opener.open(0, &sealed.ciphertext)?, h(&c.offer));
        }
        Ok(())
    }
}
