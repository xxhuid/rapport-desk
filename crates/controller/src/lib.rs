//! The controller (C) side of a connection, without platform code
//! (`docs/stage2-client-design.md` §3–§6).
//!
//! * [`secret`]: the password and second-factor code, wiped after use and
//!   never printed;
//! * [`key`]: the controller key, one per OS user;
//! * [`address_book`]: known devices and their pinned agent keys;
//! * [`link`]: [`AgentLink`], the one IPC connection to the agent on this
//!   computer, shared by every session;
//! * [`connect`]: one connection attempt, from `OpenLocalSession` to a
//!   WebRTC connection whose DTLS fingerprint checked out;
//! * [`error`]: why an attempt failed, as codes the UI localizes;
//! * [`settings`]: this computer's unattended settings (password, TOTP,
//!   invite code), changed through the local agent.
//!
//! The desktop client (`apps/client`) drives this crate; the agent's end
//! to end tests use it as the real controller.
#![deny(unsafe_code)]

pub mod address_book;
pub mod connect;
pub mod error;
pub mod key;
pub mod link;
pub mod recovery;
pub mod secret;
pub mod settings;

pub use address_book::{AddressBook, BookStore, Entry};
pub use connect::{ConnectOptions, ConnectParams, Connection, Stage, connect};
pub use error::ConnectError;
pub use link::{AgentLink, Inbound, LocalSession};
pub use recovery::{RecoveryError, Restarter};
pub use secret::{Password, SecondFactorCode};
pub use settings::{RecoveryCodeList, Refusal, SettingsError, TotpSetup};

/// How a device key is shown to people comparing it (design §6.3): the
/// first 8 bytes of its SHA-256, as 4 groups of 4 hex digits.
pub fn key_fingerprint(public_key: &[u8; 32]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(public_key);
    digest[..8]
        .chunks(2)
        .map(|c| format!("{:02X}{:02X}", c[0], c[1]))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    #[test]
    fn fingerprints_are_short_and_grouped() {
        // SHA-256 of 32 zero bytes starts 66 68 7a ad f8 62 bd 77.
        assert_eq!(super::key_fingerprint(&[0; 32]), "6668 7AAD F862 BD77");
    }
}
