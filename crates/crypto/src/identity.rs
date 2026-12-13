//! Ed25519 identity keys and every signature the protocol defines.
//!
//! Each signature has its own domain-separation label so that a signature made
//! for one purpose can never be replayed for another (`docs/protocol.md` §4.2,
//! §6.3.3, §6.3.4). Message layout: `label ‖ fields`, where fixed-length
//! fields are appended as-is and variable-length fields as `LP(x)` (§7.1).

use std::fmt;

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result, fixed};
use crate::labels;
use crate::transcript::{TranscriptHash, lp_prefix};

pub const PUBLIC_KEY_LEN: usize = 32;
pub const SECRET_KEY_LEN: usize = 32;
pub const SIGNATURE_LEN: usize = 64;
/// Length of `ServerHello.nonce` (§4.1).
pub const SERVER_NONCE_LEN: usize = 32;

/// A long-term Ed25519 private key: the device key (`agent_pk`) or the
/// controller key (`controller_pk`), `docs/protocol.md` §2.1.
///
/// Zeroized on drop; `Debug` never prints key material.
pub struct IdentityKey(SigningKey);

impl IdentityKey {
    /// Generates a new key from the operating system CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; SECRET_KEY_LEN]);
        getrandom::fill(seed.as_mut()).map_err(|_| CryptoError::Rng)?;
        Ok(Self(SigningKey::from_bytes(&seed)))
    }

    /// Restores a key from its 32-byte secret, as stored by the caller.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        let seed = Zeroizing::new(fixed::<SECRET_KEY_LEN>("secret key", bytes)?);
        Ok(Self(SigningKey::from_bytes(&seed)))
    }

    /// The 32-byte secret for protected storage (DPAPI etc.). Never log it.
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; SECRET_KEY_LEN]> {
        Zeroizing::new(self.0.to_bytes())
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.0.verifying_key())
    }

    fn sign(&self, message: &[u8]) -> Signature {
        Signature(self.0.sign(message).to_bytes())
    }
}

impl fmt::Debug for IdentityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdentityKey([REDACTED])")
    }
}

/// An Ed25519 public key received from the network or from storage.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey(VerifyingKey);

impl PublicKey {
    /// Parses a public key, rejecting malformed and small-order (weak) keys.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let raw = fixed::<PUBLIC_KEY_LEN>("public key", bytes)?;
        let key = VerifyingKey::from_bytes(&raw).map_err(|_| CryptoError::InvalidPublicKey)?;
        if key.is_weak() {
            return Err(CryptoError::InvalidPublicKey);
        }
        Ok(Self(key))
    }

    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0.to_bytes()
    }

    fn verify(&self, message: &[u8], signature: &Signature) -> Result<()> {
        let sig = ed25519_dalek::Signature::from_bytes(&signature.0);
        self.0
            .verify_strict(message, &sig)
            .map_err(|_| CryptoError::BadSignature)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey(")?;
        for b in self.to_bytes() {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// A 64-byte Ed25519 signature.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Signature([u8; SIGNATURE_LEN]);

impl Signature {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        fixed("signature", bytes).map(Self)
    }

    pub fn to_bytes(&self) -> [u8; SIGNATURE_LEN] {
        self.0
    }
}

// ---------------------------------------------------------------------------
// Signaling: device registration and login (§4.2)
// ---------------------------------------------------------------------------

/// `"rapport/v1/register" ‖ server_nonce ‖ device_pk`
fn register_message(server_nonce: &[u8], device_pk: &PublicKey) -> Result<Vec<u8>> {
    let nonce = fixed::<SERVER_NONCE_LEN>("server nonce", server_nonce)?;
    let mut m = Vec::with_capacity(labels::REGISTER.len() + SERVER_NONCE_LEN + PUBLIC_KEY_LEN);
    m.extend_from_slice(labels::REGISTER);
    m.extend_from_slice(&nonce);
    m.extend_from_slice(&device_pk.to_bytes());
    Ok(m)
}

/// `"rapport/v1/login" ‖ server_nonce ‖ LP(device_id_utf8) ‖ device_pk`
fn login_message(server_nonce: &[u8], device_id: &str, device_pk: &PublicKey) -> Result<Vec<u8>> {
    let nonce = fixed::<SERVER_NONCE_LEN>("server nonce", server_nonce)?;
    let id = device_id.as_bytes();
    let mut m =
        Vec::with_capacity(labels::LOGIN.len() + SERVER_NONCE_LEN + 4 + id.len() + PUBLIC_KEY_LEN);
    m.extend_from_slice(labels::LOGIN);
    m.extend_from_slice(&nonce);
    m.extend_from_slice(&lp_prefix("device id", id)?);
    m.extend_from_slice(id);
    m.extend_from_slice(&device_pk.to_bytes());
    Ok(m)
}

/// Device side of `Register` (§4.2).
pub fn sign_register(device_key: &IdentityKey, server_nonce: &[u8]) -> Result<Signature> {
    Ok(device_key.sign(&register_message(server_nonce, &device_key.public_key())?))
}

/// Server side of `Register` (§4.2).
pub fn verify_register(
    device_pk: &PublicKey,
    server_nonce: &[u8],
    signature: &Signature,
) -> Result<()> {
    device_pk.verify(&register_message(server_nonce, device_pk)?, signature)
}

/// Device side of `Login` (§4.2).
pub fn sign_login(
    device_key: &IdentityKey,
    server_nonce: &[u8],
    device_id: &str,
) -> Result<Signature> {
    Ok(device_key.sign(&login_message(
        server_nonce,
        device_id,
        &device_key.public_key(),
    )?))
}

/// Server side of `Login` (§4.2).
pub fn verify_login(
    device_pk: &PublicKey,
    server_nonce: &[u8],
    device_id: &str,
    signature: &Signature,
) -> Result<()> {
    device_pk.verify(
        &login_message(server_nonce, device_id, device_pk)?,
        signature,
    )
}

// ---------------------------------------------------------------------------
// Local data: the agent's controller list (docs/stage2-trusted-devices-design.md §3.2)
// ---------------------------------------------------------------------------

/// The longest controller list body that is signed or checked.
pub const MAX_CONTROLLER_LIST_LEN: usize = 256 * 1024;

fn controller_list_message(body: &[u8]) -> Result<Vec<u8>> {
    if body.len() > MAX_CONTROLLER_LIST_LEN {
        return Err(CryptoError::TooLong {
            what: "controller list",
            limit: MAX_CONTROLLER_LIST_LEN,
            actual: body.len(),
        });
    }
    let mut m = Vec::with_capacity(labels::CONTROLLER_LIST.len() + body.len());
    m.extend_from_slice(labels::CONTROLLER_LIST);
    m.extend_from_slice(body);
    Ok(m)
}

/// Signs the agent's controller list with the device key. `body` is the
/// exact bytes stored next to the signature.
pub fn sign_controller_list(device_key: &IdentityKey, body: &[u8]) -> Result<Signature> {
    Ok(device_key.sign(&controller_list_message(body)?))
}

/// Checks a stored controller list against this device's own key.
pub fn verify_controller_list(
    device_pk: &PublicKey,
    body: &[u8],
    signature: &Signature,
) -> Result<()> {
    device_pk.verify(&controller_list_message(body)?, signature)
}

// ---------------------------------------------------------------------------
// Peer authentication: signatures over the transcript hash (§6.3.3, §6.3.4)
// ---------------------------------------------------------------------------

/// What a transcript signature is for. Each purpose has its own label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TranscriptSignature {
    /// `sigA` in DEVICE authentication, made with the agent's device key.
    DeviceAuthAgent,
    /// `sigC` in DEVICE authentication, made with the controller key.
    DeviceAuthController,
    /// `ControllerProof` after OPAQUE or SPAKE2, made with the controller key.
    ControllerPossession,
}

impl TranscriptSignature {
    fn label(self) -> &'static [u8] {
        match self {
            Self::DeviceAuthAgent => labels::DEVICE_AUTH_AGENT,
            Self::DeviceAuthController => labels::DEVICE_AUTH_CONTROLLER,
            Self::ControllerPossession => labels::CONTROLLER_POP,
        }
    }

    /// `label ‖ TH`
    fn message(self, th: &TranscriptHash) -> Vec<u8> {
        let label = self.label();
        let mut m = Vec::with_capacity(label.len() + th.as_bytes().len());
        m.extend_from_slice(label);
        m.extend_from_slice(th.as_bytes());
        m
    }
}

pub fn sign_transcript(
    key: &IdentityKey,
    purpose: TranscriptSignature,
    th: &TranscriptHash,
) -> Signature {
    key.sign(&purpose.message(th))
}

/// Verifies a transcript signature. `pk` must come from local trusted state
/// (pinned address book entry or trusted-device list), never from signaling.
pub fn verify_transcript(
    pk: &PublicKey,
    purpose: TranscriptSignature,
    th: &TranscriptHash,
    signature: &Signature,
) -> Result<()> {
    pk.verify(&purpose.message(th), signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_id::SessionId;
    use crate::transcript::Transcript;

    const NONCE: [u8; 32] = [7u8; 32];

    fn th(tag: &[u8]) -> TranscriptHash {
        let sid = SessionId::from_bytes(&[1u8; 16]).expect("16 bytes");
        Transcript::new(&sid, tag, b"accept")
            .expect("short input")
            .hash()
    }

    #[test]
    fn secret_round_trip() -> Result<()> {
        let k = IdentityKey::generate()?;
        let k2 = IdentityKey::from_secret_bytes(k.to_secret_bytes().as_ref())?;
        assert_eq!(k.public_key(), k2.public_key());
        assert!(IdentityKey::from_secret_bytes(&[0u8; 31]).is_err());
        Ok(())
    }

    #[test]
    fn debug_redacts_secret() -> Result<()> {
        let k = IdentityKey::generate()?;
        assert_eq!(format!("{k:?}"), "IdentityKey([REDACTED])");
        Ok(())
    }

    #[test]
    fn register_and_login() -> Result<()> {
        let k = IdentityKey::generate()?;
        let pk = k.public_key();
        let sig = sign_register(&k, &NONCE)?;
        verify_register(&pk, &NONCE, &sig)?;
        assert_eq!(
            verify_register(&pk, &[8u8; 32], &sig),
            Err(CryptoError::BadSignature)
        );

        let sig = sign_login(&k, &NONCE, "12345678903")?;
        verify_login(&pk, &NONCE, "12345678903", &sig)?;
        assert_eq!(
            verify_login(&pk, &NONCE, "12345678904", &sig),
            Err(CryptoError::BadSignature)
        );
        let other = IdentityKey::generate()?.public_key();
        assert_eq!(
            verify_login(&other, &NONCE, "12345678903", &sig),
            Err(CryptoError::BadSignature)
        );
        Ok(())
    }

    #[test]
    fn register_signature_is_not_a_login_signature() -> Result<()> {
        let k = IdentityKey::generate()?;
        let sig = sign_register(&k, &NONCE)?;
        assert_eq!(
            verify_login(&k.public_key(), &NONCE, "", &sig),
            Err(CryptoError::BadSignature)
        );
        Ok(())
    }

    #[test]
    fn nonce_length_is_checked() -> Result<()> {
        let k = IdentityKey::generate()?;
        assert!(matches!(
            sign_register(&k, &[0u8; 31]),
            Err(CryptoError::BadLength { .. })
        ));
        assert!(sign_login(&k, &[0u8; 33], "1").is_err());
        Ok(())
    }

    #[test]
    fn transcript_signatures_are_purpose_bound() -> Result<()> {
        let k = IdentityKey::generate()?;
        let pk = k.public_key();
        let t = th(b"request");
        let sig = sign_transcript(&k, TranscriptSignature::ControllerPossession, &t);
        verify_transcript(&pk, TranscriptSignature::ControllerPossession, &t, &sig)?;
        for other in [
            TranscriptSignature::DeviceAuthAgent,
            TranscriptSignature::DeviceAuthController,
        ] {
            assert_eq!(
                verify_transcript(&pk, other, &t, &sig),
                Err(CryptoError::BadSignature)
            );
        }
        assert_eq!(
            verify_transcript(
                &pk,
                TranscriptSignature::ControllerPossession,
                &th(b"other"),
                &sig
            ),
            Err(CryptoError::BadSignature)
        );
        Ok(())
    }

    #[test]
    fn tampered_signature_fails() -> Result<()> {
        let k = IdentityKey::generate()?;
        let t = th(b"request");
        let mut raw = sign_transcript(&k, TranscriptSignature::DeviceAuthAgent, &t).to_bytes();
        raw[10] ^= 1;
        let sig = Signature::from_bytes(&raw)?;
        assert_eq!(
            verify_transcript(
                &k.public_key(),
                TranscriptSignature::DeviceAuthAgent,
                &t,
                &sig
            ),
            Err(CryptoError::BadSignature)
        );
        assert!(Signature::from_bytes(&raw[..63]).is_err());
        Ok(())
    }

    #[test]
    fn controller_list_signature() -> Result<()> {
        let k = IdentityKey::generate()?;
        let body = br#"{"counter":3}"#;
        let sig = sign_controller_list(&k, body)?;
        verify_controller_list(&k.public_key(), body, &sig)?;
        // Another body, another key, or a transcript signature over the
        // same bytes do not verify.
        assert_eq!(
            verify_controller_list(&k.public_key(), br#"{"counter":4}"#, &sig),
            Err(CryptoError::BadSignature)
        );
        let other = IdentityKey::generate()?;
        assert_eq!(
            verify_controller_list(&other.public_key(), body, &sig),
            Err(CryptoError::BadSignature)
        );
        let too_long = vec![b'x'; MAX_CONTROLLER_LIST_LEN + 1];
        assert!(matches!(
            sign_controller_list(&k, &too_long),
            Err(CryptoError::TooLong { .. })
        ));
        assert!(matches!(
            verify_controller_list(&k.public_key(), &too_long, &sig),
            Err(CryptoError::TooLong { .. })
        ));
        Ok(())
    }

    #[test]
    fn rejects_bad_public_keys() {
        // Identity point (small order) and wrong length.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert_eq!(
            PublicKey::from_bytes(&identity),
            Err(CryptoError::InvalidPublicKey)
        );
        assert!(matches!(
            PublicKey::from_bytes(&[0u8; 31]),
            Err(CryptoError::BadLength { .. })
        ));
    }
}
