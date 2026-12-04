use thiserror::Error;

/// Errors from the cryptographic layer.
///
/// Messages never contain key material or plaintext. Callers map these to
/// protocol `ErrorCode`s (`docs/protocol.md` §10) and, for every variant except
/// [`CryptoError::Rng`], treat the peer as untrusted and end the session.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("{what} has length {actual}, expected {expected}")]
    BadLength {
        what: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error("{what} is too long: {actual} bytes, limit {limit}")]
    TooLong {
        what: &'static str,
        limit: usize,
        actual: usize,
    },
    #[error("invalid Ed25519 public key")]
    InvalidPublicKey,
    #[error("signature verification failed")]
    BadSignature,
    #[error("shared secret is all zeros")]
    WeakSharedSecret,
    #[error("key confirmation failed")]
    BadConfirmation,
    #[error("sealed message sequence {seq} is not above the last accepted {last}")]
    Replay { seq: u64, last: u64 },
    #[error("sealed message failed to decrypt")]
    DecryptFailed,
    #[error("sealed channel was closed after a failure")]
    ChannelPoisoned,
    #[error("sealed message failed to encrypt")]
    EncryptFailed,
    #[error("sealed message sequence space exhausted")]
    SequenceExhausted,
    #[error("operating system random number generator failed")]
    Rng,
}

pub type Result<T> = std::result::Result<T, CryptoError>;

/// Checks that `bytes` has exactly `N` bytes and copies them out.
pub(crate) fn fixed<const N: usize>(what: &'static str, bytes: &[u8]) -> Result<[u8; N]> {
    bytes.try_into().map_err(|_| CryptoError::BadLength {
        what,
        expected: N,
        actual: bytes.len(),
    })
}
