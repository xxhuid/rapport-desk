//! Transcript hash (`docs/protocol.md` §7.1).
//!
//! ```text
//! LP(x) = u32_be(len(x)) ‖ x
//! TH0   = SHA-256("rapport/v1/transcript" ‖ LP(session_id) ‖ LP(ConnectRequest) ‖ LP(ConnectAccept))
//! TH_n  = SHA-256(TH_{n-1} ‖ LP(n-th authentication message))
//! ```
//!
//! All inputs are the sender's original bytes; never re-serialize a decoded
//! message before hashing it.

use std::fmt;

use sha2::{Digest, Sha256};

use crate::error::{CryptoError, Result};
use crate::labels;
use crate::session_id::SessionId;

/// Length of a transcript hash in bytes.
pub const TRANSCRIPT_HASH_LEN: usize = 32;

/// A transcript hash value. Public (both peers compute it from messages that
/// crossed the signaling server), but it binds everything derived from it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TranscriptHash([u8; TRANSCRIPT_HASH_LEN]);

impl TranscriptHash {
    pub fn as_bytes(&self) -> &[u8; TRANSCRIPT_HASH_LEN] {
        &self.0
    }
}

impl fmt::Debug for TranscriptHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TranscriptHash(")?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// Running transcript of one connection attempt.
#[derive(Clone, Debug)]
pub struct Transcript {
    session_id: SessionId,
    hash: TranscriptHash,
    absorbed: u32,
}

impl Transcript {
    /// Starts the transcript (`TH0`) from the raw `ConnectRequest` and
    /// `ConnectAccept` bytes.
    pub fn new(
        session_id: &SessionId,
        connect_request: &[u8],
        connect_accept: &[u8],
    ) -> Result<Self> {
        let mut h = Sha256::new();
        h.update(labels::TRANSCRIPT);
        update_lp(&mut h, session_id.as_bytes())?;
        update_lp(&mut h, connect_request)?;
        update_lp(&mut h, connect_accept)?;
        Ok(Self {
            session_id: *session_id,
            hash: TranscriptHash(h.finalize().into()),
            absorbed: 0,
        })
    }

    /// Adds the next key-exchange public value (`TH_n`). Only the values listed
    /// in §7.1 go in; MACs and signatures never do.
    pub fn absorb(&mut self, message: &[u8]) -> Result<()> {
        let mut h = Sha256::new();
        h.update(self.hash.0);
        update_lp(&mut h, message)?;
        self.hash = TranscriptHash(h.finalize().into());
        self.absorbed = self.absorbed.saturating_add(1);
        Ok(())
    }

    /// The current transcript hash.
    pub fn hash(&self) -> TranscriptHash {
        self.hash
    }

    /// How many messages were absorbed after `TH0`. Authentication methods
    /// check that they start from `TH0` (0).
    pub fn absorbed_count(&self) -> u32 {
        self.absorbed
    }

    /// Fails unless nothing was absorbed yet.
    pub(crate) fn require_th0(&self) -> Result<()> {
        if self.absorbed == 0 {
            Ok(())
        } else {
            Err(CryptoError::TranscriptNotAtStart)
        }
    }

    /// The session ID bound into `TH0`.
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }
}

/// Feeds `LP(x)` into a hash.
fn update_lp(h: &mut Sha256, x: &[u8]) -> Result<()> {
    h.update(lp_prefix("transcript input", x)?);
    h.update(x);
    Ok(())
}

/// The 4-byte big-endian length prefix of `LP(x)`.
pub(crate) fn lp_prefix(what: &'static str, x: &[u8]) -> Result<[u8; 4]> {
    u32::try_from(x.len())
        .map(u32::to_be_bytes)
        .map_err(|_| CryptoError::TooLong {
            what,
            limit: u32::MAX as usize,
            actual: x.len(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(b: u8) -> SessionId {
        SessionId::from_bytes(&[b; 16]).expect("16 bytes")
    }

    #[test]
    fn every_input_changes_the_hash() -> Result<()> {
        let base = Transcript::new(&sid(1), b"req", b"acc")?.hash();
        assert_ne!(base, Transcript::new(&sid(2), b"req", b"acc")?.hash());
        assert_ne!(base, Transcript::new(&sid(1), b"reX", b"acc")?.hash());
        assert_ne!(base, Transcript::new(&sid(1), b"req", b"acX")?.hash());
        let mut t = Transcript::new(&sid(1), b"req", b"acc")?;
        t.absorb(b"ke1")?;
        assert_ne!(base, t.hash());
        Ok(())
    }

    #[test]
    fn length_prefix_prevents_boundary_shifts() -> Result<()> {
        // Moving bytes between adjacent fields must change the hash.
        let a = Transcript::new(&sid(1), b"ab", b"c")?.hash();
        let b = Transcript::new(&sid(1), b"a", b"bc")?.hash();
        assert_ne!(a, b);
        Ok(())
    }

    #[test]
    fn absorb_order_matters() -> Result<()> {
        let mut x = Transcript::new(&sid(1), b"req", b"acc")?;
        x.absorb(b"one")?;
        x.absorb(b"two")?;
        let mut y = Transcript::new(&sid(1), b"req", b"acc")?;
        y.absorb(b"two")?;
        y.absorb(b"one")?;
        assert_ne!(x.hash(), y.hash());
        Ok(())
    }
}
