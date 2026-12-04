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

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};
use crate::labels;
use crate::sealed::{Direction, Opener, Sealer};
use crate::session_id::SessionId;
use crate::transcript::TranscriptHash;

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

/// All keys derived from one authentication. Zeroized on drop; `Debug` never
/// prints key material.
pub struct SessionKeys {
    th: TranscriptHash,
    c2a: Key,
    a2c: Key,
    confirm_c: Key,
    confirm_a: Key,
    exporter: Key,
}

impl SessionKeys {
    /// Derives the session keys from the authentication method's output `K`
    /// and the final transcript hash `TH`.
    pub fn derive(shared_secret: &[u8], th: &TranscriptHash) -> Result<Self> {
        if shared_secret.len() < MIN_SHARED_SECRET_LEN {
            return Err(CryptoError::BadLength {
                what: "shared secret",
                expected: MIN_SHARED_SECRET_LEN,
                actual: shared_secret.len(),
            });
        }
        let hk = Hkdf::<Sha256>::new(Some(th.as_bytes()), shared_secret);
        let expand = |info: &[u8]| -> Key {
            let mut okm = Zeroizing::new([0u8; KEY_LEN]);
            // 32 bytes is far below HKDF-SHA256's 255 * 32 byte output limit.
            hk.expand(info, okm.as_mut())
                .expect("32-byte HKDF-SHA256 output is always valid");
            okm
        };
        Ok(Self {
            th: *th,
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

    fn confirm_mac(&self, sender: Role) -> Hmac<Sha256> {
        let key = match sender {
            Role::Controller => &self.confirm_c,
            Role::Agent => &self.confirm_a,
        };
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key.as_ref())
            .expect("HMAC accepts keys of any length");
        mac.update(labels::CONFIRM);
        mac.update(self.th.as_bytes());
        mac
    }

    /// The key-confirmation MAC that `sender` sends to prove it holds the keys.
    pub fn confirmation(&self, sender: Role) -> [u8; CONFIRMATION_LEN] {
        self.confirm_mac(sender).finalize().into_bytes().into()
    }

    /// Checks the peer's key-confirmation MAC in constant time.
    pub fn verify_confirmation(&self, sender: Role, mac: &[u8]) -> Result<()> {
        self.confirm_mac(sender)
            .verify_slice(mac)
            .map_err(|_| CryptoError::BadConfirmation)
    }

    /// The exporter key, for binding later secrets such as restore tokens.
    pub fn exporter_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(*self.exporter)
    }

    /// Splits the keys into this side's sealed channel: a sealer for outgoing
    /// and an opener for incoming messages. Confirmation and exporter keys are
    /// dropped (and zeroized), so take what you need first.
    pub fn into_channel(self, me: Role, session_id: SessionId) -> (Sealer, Opener) {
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
            Sealer::new(Zeroizing::new(**send_key), session_id, send_dir),
            Opener::new(Zeroizing::new(**recv_key), session_id, recv_dir),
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

    fn th(tag: &[u8]) -> TranscriptHash {
        let sid = SessionId::from_bytes(&[3u8; 16]).expect("16 bytes");
        Transcript::new(&sid, tag, b"accept")
            .expect("short input")
            .hash()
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
