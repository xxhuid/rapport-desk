//! Cryptographic building blocks for Rapport (`docs/protocol.md` §2, §4.2, §6.3, §7).
//!
//! - [`identity`]: Ed25519 device and controller keys, and every signature the
//!   protocol defines (registration, login, transcript signatures).
//! - [`transcript`]: the transcript hash `TH`.
//! - [`schedule`]: HKDF key schedule and key confirmation.
//! - [`sealed`]: sealed peer messages (ChaCha20-Poly1305, per-direction keys,
//!   strictly increasing sequence numbers).
//!
//! - [`opaque`]: OPAQUE long-term password registration and login.
//! - [`device`]: DEVICE authentication (trusted devices, later restore).
//! - [`totp`]: TOTP second factor and recovery codes.
//!
//! SPAKE2 builds on these in a later task.
//! Changes to this crate must be reviewed in a separate session (AGENTS.md §6.8).
//!
//! Secret types zeroize on drop and never print key material through `Debug`.
#![forbid(unsafe_code)]

pub mod device;
mod error;
pub mod identity;
pub mod opaque;
pub mod password;
pub mod schedule;
pub mod sealed;
mod session_id;
pub mod totp;
pub mod transcript;

pub use device::{AgentDeviceAuth, ControllerDeviceAuth};
pub use error::{CryptoError, Result};
pub use identity::{IdentityKey, PublicKey, Signature, TranscriptSignature};
pub use opaque::{AgentLogin, ControllerLogin, PasswordRecord};
pub use schedule::{Role, SessionKeys};
pub use sealed::{Opener, SealedMessage, Sealer};
pub use session_id::{SESSION_ID_LEN, SessionId};
pub use totp::{RecoveryCodeHashes, TotpSecret, TotpVerifier};
pub use transcript::{Transcript, TranscriptHash};

/// Domain-separation labels (`docs/protocol.md` §4.2, §6.3, §7).
pub mod labels {
    pub const REGISTER: &[u8] = b"rapport/v1/register";
    pub const LOGIN: &[u8] = b"rapport/v1/login";
    pub const TRANSCRIPT: &[u8] = b"rapport/v1/transcript";
    pub const DEVICE_AUTH_AGENT: &[u8] = b"rapport/v1/device-auth/A";
    pub const DEVICE_AUTH_CONTROLLER: &[u8] = b"rapport/v1/device-auth/C";
    pub const CONTROLLER_POP: &[u8] = b"rapport/v1/controller-pop";
    /// The agent's signed controller list (trusted devices, allow list).
    pub const CONTROLLER_LIST: &[u8] = b"rapport/v1/controller-list";
    pub const SEAL_C2A: &[u8] = b"rapport/v1/seal c2a";
    pub const SEAL_A2C: &[u8] = b"rapport/v1/seal a2c";
    pub const CONFIRM_C: &[u8] = b"rapport/v1/confirm c";
    pub const CONFIRM_A: &[u8] = b"rapport/v1/confirm a";
    pub const CONFIRM: &[u8] = b"rapport/v1/confirm";
    pub const EXPORTER: &[u8] = b"rapport/v1/exporter";
    pub const SEALED_AAD: &[u8] = b"rapport/v1/sealed";
}

#[cfg(test)]
mod tests {
    use super::labels::*;

    /// No signature label may be a prefix of another, or a signature for one
    /// purpose could be reinterpreted as one for another. Add every new label
    /// used with an Ed25519 key here.
    #[test]
    fn signature_labels_are_prefix_free() {
        let signed = [
            REGISTER,
            LOGIN,
            DEVICE_AUTH_AGENT,
            DEVICE_AUTH_CONTROLLER,
            CONTROLLER_POP,
            CONTROLLER_LIST,
        ];
        for (i, a) in signed.iter().enumerate() {
            for (j, b) in signed.iter().enumerate() {
                if i != j {
                    assert!(!b.starts_with(a), "{a:?} is a prefix of {b:?}");
                }
            }
        }
    }

    #[test]
    fn labels_are_unique_and_versioned() {
        let all = [
            REGISTER,
            LOGIN,
            TRANSCRIPT,
            DEVICE_AUTH_AGENT,
            DEVICE_AUTH_CONTROLLER,
            CONTROLLER_POP,
            CONTROLLER_LIST,
            SEAL_C2A,
            SEAL_A2C,
            CONFIRM_C,
            CONFIRM_A,
            CONFIRM,
            EXPORTER,
            SEALED_AAD,
        ];
        for (i, a) in all.iter().enumerate() {
            assert!(a.starts_with(b"rapport/v1/"));
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }
}
