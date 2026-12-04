//! Key schedule and key confirmation (`docs/protocol.md` §7.2).
//!
//! ```text
//! PRK      = HKDF-Extract(salt = TH, IKM = K)
//! k_c2a    = HKDF-Expand(PRK, "rapport/v1/seal c2a", 32)
//! k_a2c    = HKDF-Expand(PRK, "rapport/v1/seal a2c", 32)
//! k_conf_c = HKDF-Expand(PRK, "rapport/v1/confirm c", 32)
//! k_conf_a = HKDF-Expand(PRK, "rapport/v1/confirm a", 32)
//! k_export = HKDF-Expand(PRK, "rapport/v1/exporter", 32)
//! confirm  = HMAC-SHA256(k_conf_x, "rapport/v1/confirm" ‖ TH)
//! ```

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};
use crate::labels;
use crate::sealed::{Direction, Opener, Sealer};
use crate::session_id::SessionId;
use crate::transcript::{Transcript, TranscriptHash};

pub const KEY_LEN: usize = 32;
pub const CONFIRMATION_LEN: usize = 32;
/// Shortest accepted shared secret `K`. Every method yields at least 32 bytes
/// (X25519, SPAKE2); OPAQUE yields 64.
pub const MIN_SHARED_SECRET_LEN: usize = 32;

/// Which side of the connection this process is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// C, the side that initiates the connection.
    Controller,
    /// A, the controlled device.
    Agent,
}

type Key = Zeroizing<[u8; KEY_LEN]>;

// Hash states keyed with secrets (HMAC, Ed25519 signing) and MAC outputs must
// be wiped on drop (AGENTS.md §5). This fails to compile if the `zeroize`
// features in Cargo.toml are lost.
const _: fn() = || {
    fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    wiped_on_drop::<sha2::block_api::Sha256VarCore>();
    wiped_on_drop::<sha2::block_api::Sha512VarCore>();
    wiped_on_drop::<hmac::digest::CtOutput<Hmac<Sha256>>>();
};

/// HMAC-SHA256 of the concatenated `parts`, into a zeroizing buffer.
pub(crate) fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Key {
    // HMAC accepts keys of any length, so this cannot fail.
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts keys of any length");
    for part in parts {
        mac.update(part);
    }
    // `CtOutput` is wiped on drop; copy straight into the zeroizing buffer.
    let out = mac.finalize();
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(out.as_bytes());
    key
}

/// All keys derived from one authentication. Zeroized on drop; `Debug` never
/// prints key material.
pub struct SessionKeys {
    session_id: SessionId,
    th: TranscriptHash,
    c2a: Key,
    a2c: Key,
    confirm_c: Key,
    confirm_a: Key,
    exporter: Key,
}

impl SessionKeys {
    /// Derives the session keys from the authentication method's output `K`
    /// and the transcript once every key-exchange value is in it.
    ///
    /// HKDF-SHA256 (RFC 5869) is written out here on top of HMAC so that the
    /// PRK and every intermediate state are zeroized; with 32-byte outputs,
    /// Expand is the single block `T(1) = HMAC(PRK, info ‖ 0x01)`.
    pub fn derive(shared_secret: &[u8], transcript: &Transcript) -> Result<Self> {
        if shared_secret.len() < MIN_SHARED_SECRET_LEN {
            return Err(CryptoError::BadLength {
                what: "shared secret",
                expected: MIN_SHARED_SECRET_LEN,
                actual: shared_secret.len(),
            });
        }
        // An all-zero K (e.g. X25519 with a small-order peer key) would let
        // anyone compute the session keys.
        let any_bit = shared_secret.iter().fold(0u8, |acc, b| acc | b);
        if bool::from(any_bit.ct_eq(&0)) {
            return Err(CryptoError::WeakSharedSecret);
        }
        let th = transcript.hash();
        let prk = hmac_sha256(th.as_bytes(), &[shared_secret]);
        let expand = |info: &[u8]| hmac_sha256(prk.as_ref(), &[info, &[0x01]]);
        Ok(Self {
            session_id: transcript.session_id(),
            th,
            c2a: expand(labels::SEAL_C2A),
            a2c: expand(labels::SEAL_A2C),
            confirm_c: expand(labels::CONFIRM_C),
            confirm_a: expand(labels::CONFIRM_A),
            exporter: expand(labels::EXPORTER),
        })
    }

    /// The transcript hash these keys are bound to.
    pub fn transcript_hash(&self) -> TranscriptHash {
        self.th
    }

    /// The key-confirmation MAC that `sender` sends to prove it holds the keys.
    pub fn confirmation(&self, sender: Role) -> [u8; CONFIRMATION_LEN] {
        *self.confirm_mac(sender)
    }

    fn confirm_mac(&self, sender: Role) -> Key {
        let key = match sender {
            Role::Controller => &self.confirm_c,
            Role::Agent => &self.confirm_a,
        };
        hmac_sha256(key.as_ref(), &[labels::CONFIRM, self.th.as_bytes()])
    }

    /// Checks the peer's key-confirmation MAC in constant time.
    pub fn verify_confirmation(&self, sender: Role, mac: &[u8]) -> Result<()> {
        let expected = self.confirm_mac(sender);
        if mac.len() == CONFIRMATION_LEN && bool::from(expected.as_ref().ct_eq(mac)) {
            Ok(())
        } else {
            Err(CryptoError::BadConfirmation)
        }
    }

    /// The exporter key, for binding later secrets such as restore tokens.
    pub fn exporter_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(*self.exporter)
    }

    /// Splits the keys into this side's sealed channel: a sealer for outgoing
    /// and an opener for incoming messages, bound to the transcript's session
    /// ID. Confirmation and exporter keys are dropped (and zeroized), so take
    /// what you need first.
    pub fn into_channel(self, me: Role) -> (Sealer, Opener) {
        let (send_key, send_dir, recv_key, recv_dir) = match me {
            Role::Controller => (
                &self.c2a,
                Direction::ControllerToAgent,
                &self.a2c,
                Direction::AgentToController,
            ),
            Role::Agent => (
                &self.a2c,
                Direction::AgentToController,
                &self.c2a,
                Direction::ControllerToAgent,
            ),
        };
        (
            Sealer::new(Zeroizing::new(**send_key), self.session_id, send_dir),
            Opener::new(Zeroizing::new(**recv_key), self.session_id, recv_dir),
        )
    }
}

impl fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionKeys")
            .field("th", &self.th)
            .field("keys", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transcript::Transcript;

    fn th(tag: &[u8]) -> Transcript {
        let sid = SessionId::from_bytes(&[3u8; 16]).expect("16 bytes");
        Transcript::new(&sid, tag, b"accept").expect("short input")
    }

    #[test]
    fn both_sides_agree_and_keys_differ() -> Result<()> {
        let k = [9u8; 64];
        let c = SessionKeys::derive(&k, &th(b"r"))?;
        let a = SessionKeys::derive(&k, &th(b"r"))?;
        a.verify_confirmation(Role::Controller, &c.confirmation(Role::Controller))?;
        c.verify_confirmation(Role::Agent, &a.confirmation(Role::Agent))?;
        let all = [&*c.c2a, &*c.a2c, &*c.confirm_c, &*c.confirm_a, &*c.exporter];
        for (i, x) in all.iter().enumerate() {
            for y in &all[i + 1..] {
                assert_ne!(x, y);
            }
        }
        Ok(())
    }

    #[test]
    fn confirmation_fails_on_any_mismatch() -> Result<()> {
        let c = SessionKeys::derive(&[9u8; 32], &th(b"r"))?;
        let mac = c.confirmation(Role::Controller);

        // Wrong role: a reflected MAC must not verify.
        assert_eq!(
            c.verify_confirmation(Role::Agent, &mac),
            Err(CryptoError::BadConfirmation)
        );
        // Different secret (wrong password).
        let wrong_k = SessionKeys::derive(&[8u8; 32], &th(b"r"))?;
        assert_eq!(
            wrong_k.verify_confirmation(Role::Controller, &mac),
            Err(CryptoError::BadConfirmation)
        );
        // Different transcript (tampered handshake).
        let wrong_th = SessionKeys::derive(&[9u8; 32], &th(b"x"))?;
        assert_eq!(
            wrong_th.verify_confirmation(Role::Controller, &mac),
            Err(CryptoError::BadConfirmation)
        );
        // Truncated or flipped MAC.
        assert_eq!(
            c.verify_confirmation(Role::Controller, &mac[..31]),
            Err(CryptoError::BadConfirmation)
        );
        let mut flipped = mac;
        flipped[0] ^= 1;
        assert_eq!(
            c.verify_confirmation(Role::Controller, &flipped),
            Err(CryptoError::BadConfirmation)
        );
        Ok(())
    }

    #[test]
    fn rejects_all_zero_shared_secret() {
        assert_eq!(
            SessionKeys::derive(&[0u8; 32], &th(b"r")).map(|_| ()),
            Err(CryptoError::WeakSharedSecret)
        );
        let mut almost = [0u8; 64];
        almost[63] = 1;
        assert!(SessionKeys::derive(&almost, &th(b"r")).is_ok());
    }

    #[test]
    fn rejects_short_shared_secret() {
        assert!(matches!(
            SessionKeys::derive(&[1u8; 31], &th(b"r")),
            Err(CryptoError::BadLength { .. })
        ));
    }

    #[test]
    fn debug_redacts_keys() -> Result<()> {
        let c = SessionKeys::derive(&[9u8; 32], &th(b"r"))?;
        let s = format!("{c:?}");
        assert!(s.contains("[REDACTED]"));
        assert!(!s.contains("c2a"));
        Ok(())
    }
}
