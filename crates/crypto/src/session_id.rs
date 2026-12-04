use std::fmt;

use crate::error::{CryptoError, Result, fixed};

/// Length of a session ID in bytes (`docs/protocol.md` §2.3).
pub const SESSION_ID_LEN: usize = 16;

/// The 16-byte random session ID chosen by the controller for each connection.
///
/// Not secret: it travels in clear through the signaling server.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId([u8; SESSION_ID_LEN]);

impl SessionId {
    /// Generates a new session ID from the operating system CSPRNG.
    pub fn random() -> Result<Self> {
        let mut id = [0u8; SESSION_ID_LEN];
        getrandom::fill(&mut id).map_err(|_| CryptoError::Rng)?;
        Ok(Self(id))
    }

    /// Parses a session ID received from the network.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        fixed("session id", bytes).map(Self)
    }

    pub fn as_bytes(&self) -> &[u8; SESSION_ID_LEN] {
        &self.0
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionId(")?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_ids_differ() -> Result<()> {
        assert_ne!(SessionId::random()?, SessionId::random()?);
        Ok(())
    }

    #[test]
    fn rejects_wrong_length() {
        assert!(matches!(
            SessionId::from_bytes(&[0u8; 15]),
            Err(CryptoError::BadLength { actual: 15, .. })
        ));
        assert!(SessionId::from_bytes(&[0u8; 17]).is_err());
    }
}
