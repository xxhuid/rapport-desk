//! Sealed peer messages (`docs/protocol.md` §7.3).
//!
//! ```text
//! nonce      = 4 zero bytes ‖ u64_be(seq)
//! aad        = "rapport/v1/sealed" ‖ session_id ‖ direction byte ‖ u64_be(seq)
//! ciphertext = ChaCha20-Poly1305(k_dir, nonce, aad, SealedPayload bytes)
//! ```
//!
//! Each direction has its own key and its own `seq`, starting at 0 and going up
//! by exactly one per message. Signaling is reliable and ordered, so any other
//! `seq` (replay, reordering, or a message dropped in between) means tampering.
//! After any failure the opener refuses all further messages: the caller must
//! end the session (`SEALED_DECRYPT_FAILED`).
//!
//! Once the session is up and its DTLS certificate verified, signaling may
//! lose messages for real (a dead connection not noticed yet, `PEER_OFFLINE`,
//! a reconnecting local IPC link), and recovery (`docs/stage2-ice-recovery-design.md`
//! §5) must survive that. [`Opener::tolerate_loss`] then switches to: any
//! `seq` above the last accepted one is fine (gaps allowed, never backwards,
//! so a replay is still refused), and a rejected message is just dropped:
//! it no longer poisons the opener.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};
use crate::labels;
use crate::schedule::KEY_LEN;
use crate::session_id::SessionId;

/// Poly1305 tag length appended to every ciphertext.
pub const TAG_LEN: usize = 16;

/// Largest `SealedPayload` accepted. The protocol frame limit is 64 KiB per
/// signaling message (§3.1, §11) and a `PeerEnvelope` may carry several sealed
/// messages (`piggyback_sealed`), so one payload gets at most half of that. An
/// SDP is a few KiB.
pub const MAX_PLAINTEXT_LEN: usize = 32 * 1024;

/// Direction byte in the associated data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Direction {
    ControllerToAgent = 0x01,
    AgentToController = 0x02,
}

/// One sealed message as carried in `Sealed{seq, ciphertext}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedMessage {
    pub seq: u64,
    pub ciphertext: Vec<u8>,
}

fn nonce(seq: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&seq.to_be_bytes());
    Nonce::from(n)
}

fn aad(session_id: &SessionId, dir: Direction, seq: u64) -> Vec<u8> {
    let mut a = Vec::with_capacity(labels::SEALED_AAD.len() + 16 + 1 + 8);
    a.extend_from_slice(labels::SEALED_AAD);
    a.extend_from_slice(session_id.as_bytes());
    a.push(dir as u8);
    a.extend_from_slice(&seq.to_be_bytes());
    a
}

// The cipher holds a copy of the key; it must be wiped on drop. This fails to
// compile if the `zeroize` feature in Cargo.toml is lost.
const _: fn() = || {
    fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    wiped_on_drop::<ChaCha20Poly1305>();
};

fn cipher(key: &[u8; KEY_LEN]) -> ChaCha20Poly1305 {
    <ChaCha20Poly1305 as KeyInit>::new(key.into())
}

/// Seals this side's outgoing messages.
pub struct Sealer {
    key: Zeroizing<[u8; KEY_LEN]>,
    session_id: SessionId,
    dir: Direction,
    next_seq: u64,
}

impl Sealer {
    pub(crate) fn new(
        key: Zeroizing<[u8; KEY_LEN]>,
        session_id: SessionId,
        dir: Direction,
    ) -> Self {
        Self {
            key,
            session_id,
            dir,
            next_seq: 0,
        }
    }

    /// Encrypts one serialized `SealedPayload` under the next sequence number.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<SealedMessage> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(CryptoError::TooLong {
                what: "sealed payload",
                limit: MAX_PLAINTEXT_LEN,
                actual: plaintext.len(),
            });
        }
        // u64::MAX is never used, so the counter cannot wrap.
        if self.next_seq == u64::MAX {
            return Err(CryptoError::SequenceExhausted);
        }
        let seq = self.next_seq;
        let ad = aad(&self.session_id, self.dir, seq);
        let ciphertext = cipher(&self.key)
            .encrypt(
                &nonce(seq),
                Payload {
                    msg: plaintext,
                    aad: &ad,
                },
            )
            .map_err(|_| CryptoError::EncryptFailed)?;
        self.next_seq += 1;
        Ok(SealedMessage { seq, ciphertext })
    }
}

impl fmt::Debug for Sealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sealer")
            .field("dir", &self.dir)
            .field("next_seq", &self.next_seq)
            .finish_non_exhaustive()
    }
}

/// Opens the peer's incoming messages.
pub struct Opener {
    key: Zeroizing<[u8; KEY_LEN]>,
    session_id: SessionId,
    dir: Direction,
    next_seq: u64,
    poisoned: bool,
    /// See [`Opener::tolerate_loss`].
    lossy: bool,
}

impl Opener {
    pub(crate) fn new(
        key: Zeroizing<[u8; KEY_LEN]>,
        session_id: SessionId,
        dir: Direction,
    ) -> Self {
        Self {
            key,
            session_id,
            dir,
            next_seq: 0,
            poisoned: false,
            lossy: false,
        }
    }

    /// From now on, accepts gaps in `seq` and drops rejected messages
    /// instead of failing for good (module docs). Only for after the DTLS
    /// certificate was verified: before that, a lost message means the
    /// handshake was tampered with. A poisoned opener stays poisoned.
    pub fn tolerate_loss(&mut self) {
        self.lossy = true;
    }

    pub fn tolerates_loss(&self) -> bool {
        self.lossy
    }

    /// Decrypts one sealed message. Any error poisons the opener; every later
    /// call then fails with [`CryptoError::ChannelPoisoned`].
    pub fn open(&mut self, seq: u64, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if self.poisoned {
            return Err(CryptoError::ChannelPoisoned);
        }
        let result = self.try_open(seq, ciphertext);
        match &result {
            // `next_seq <= seq < u64::MAX` here, so this cannot overflow.
            Ok(_) => self.next_seq = seq + 1,
            // Dropped: `next_seq` is unchanged, so only an authentic
            // message ever moves it.
            Err(_) if self.lossy => {}
            Err(_) => self.poisoned = true,
        }
        result
    }

    fn try_open(&self, seq: u64, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let in_order = if self.lossy {
            seq >= self.next_seq
        } else {
            seq == self.next_seq
        };
        // The sealer never uses u64::MAX, so it is never a valid sequence.
        if !in_order || seq == u64::MAX {
            return Err(CryptoError::UnexpectedSeq {
                expected: self.next_seq,
                actual: seq,
            });
        }
        if ciphertext.len() > MAX_PLAINTEXT_LEN + TAG_LEN {
            return Err(CryptoError::TooLong {
                what: "sealed ciphertext",
                limit: MAX_PLAINTEXT_LEN + TAG_LEN,
                actual: ciphertext.len(),
            });
        }
        let ad = aad(&self.session_id, self.dir, seq);
        cipher(&self.key)
            .decrypt(
                &nonce(seq),
                Payload {
                    msg: ciphertext,
                    aad: &ad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::DecryptFailed)
    }
}

impl fmt::Debug for Opener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opener")
            .field("dir", &self.dir)
            .field("next_seq", &self.next_seq)
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schedule::{Role, SessionKeys};
    use crate::transcript::Transcript;

    fn sid(b: u8) -> SessionId {
        SessionId::from_bytes(&[b; 16]).expect("16 bytes")
    }

    /// Controller and agent channels for the same session.
    fn pair(k: u8) -> ((Sealer, Opener), (Sealer, Opener)) {
        let t = Transcript::new(&sid(5), b"req", b"acc").expect("short input");
        let c = SessionKeys::derive(&[k; 32], &t).expect("valid secret");
        let a = SessionKeys::derive(&[k; 32], &t).expect("valid secret");
        (
            c.into_channel(Role::Controller),
            a.into_channel(Role::Agent),
        )
    }

    #[test]
    fn round_trip_both_directions() -> Result<()> {
        let ((mut c_seal, mut c_open), (mut a_seal, mut a_open)) = pair(1);
        for i in 0..3u8 {
            let m = c_seal.seal(&[i; 100])?;
            assert_eq!(m.seq, u64::from(i));
            assert_eq!(a_open.open(m.seq, &m.ciphertext)?.as_slice(), &[i; 100]);
        }
        let m = a_seal.seal(b"answer")?;
        assert_eq!(c_open.open(m.seq, &m.ciphertext)?.as_slice(), b"answer");
        Ok(())
    }

    #[test]
    fn replay_is_rejected_and_poisons() -> Result<()> {
        let ((mut c_seal, _), (_, mut a_open)) = pair(1);
        let m0 = c_seal.seal(b"zero")?;
        let m1 = c_seal.seal(b"one")?;
        a_open.open(m0.seq, &m0.ciphertext)?;
        a_open.open(m1.seq, &m1.ciphertext)?;
        assert_eq!(
            a_open.open(m1.seq, &m1.ciphertext),
            Err(CryptoError::UnexpectedSeq {
                expected: 2,
                actual: 1
            })
        );
        let m2 = c_seal.seal(b"two")?;
        assert_eq!(
            a_open.open(m2.seq, &m2.ciphertext),
            Err(CryptoError::ChannelPoisoned)
        );
        Ok(())
    }

    #[test]
    fn reordering_is_rejected() -> Result<()> {
        let ((mut c_seal, _), (_, mut a_open)) = pair(1);
        let _m0 = c_seal.seal(b"zero")?;
        let m1 = c_seal.seal(b"one")?;
        assert_eq!(
            a_open.open(m1.seq, &m1.ciphertext),
            Err(CryptoError::UnexpectedSeq {
                expected: 0,
                actual: 1
            })
        );
        Ok(())
    }

    #[test]
    fn dropped_message_is_detected() -> Result<()> {
        // A compromised relay drops the first message.
        let ((mut c_seal, _), (_, mut a_open)) = pair(1);
        let _dropped = c_seal.seal(b"zero")?;
        let m1 = c_seal.seal(b"one")?;
        assert_eq!(
            a_open.open(m1.seq, &m1.ciphertext),
            Err(CryptoError::UnexpectedSeq {
                expected: 0,
                actual: 1
            })
        );

        // ... or one in the middle.
        let ((mut c_seal, _), (_, mut a_open)) = pair(1);
        let m0 = c_seal.seal(b"zero")?;
        let _dropped = c_seal.seal(b"one")?;
        let m2 = c_seal.seal(b"two")?;
        a_open.open(m0.seq, &m0.ciphertext)?;
        assert_eq!(
            a_open.open(m2.seq, &m2.ciphertext),
            Err(CryptoError::UnexpectedSeq {
                expected: 1,
                actual: 2
            })
        );
        Ok(())
    }

    #[test]
    fn once_tolerant_gaps_pass_but_replays_and_forgeries_do_not() -> Result<()> {
        let ((mut c_seal, _), (_, mut a_open)) = pair(1);
        let m0 = c_seal.seal(b"zero")?;
        a_open.open(m0.seq, &m0.ciphertext)?;
        a_open.tolerate_loss();
        assert!(a_open.tolerates_loss());

        // Lost on the way: the next one still opens.
        let _lost = c_seal.seal(b"one")?;
        let _lost = c_seal.seal(b"two")?;
        let m3 = c_seal.seal(b"three")?;
        assert_eq!(a_open.open(m3.seq, &m3.ciphertext)?.as_slice(), b"three");

        // A replay, of the last or an older one, is refused ...
        assert_eq!(
            a_open.open(m3.seq, &m3.ciphertext),
            Err(CryptoError::UnexpectedSeq {
                expected: 4,
                actual: 3
            })
        );
        assert!(a_open.open(m0.seq, &m0.ciphertext).is_err());
        // ... as is a forgery at a future seq, and neither moves the
        // window: the genuine next message still opens.
        let m4 = c_seal.seal(b"four")?;
        let mut forged = m4.ciphertext.clone();
        forged[0] ^= 1;
        assert_eq!(a_open.open(100, &forged), Err(CryptoError::DecryptFailed));
        assert_eq!(
            a_open.open(m4.seq, &forged),
            Err(CryptoError::DecryptFailed)
        );
        assert_eq!(a_open.open(m4.seq, &m4.ciphertext)?.as_slice(), b"four");
        // u64::MAX stays invalid.
        assert!(a_open.open(u64::MAX, &m4.ciphertext).is_err());
        Ok(())
    }

    #[test]
    fn a_poisoned_opener_stays_poisoned_when_made_tolerant() -> Result<()> {
        let ((mut c_seal, _), (_, mut a_open)) = pair(1);
        let _lost = c_seal.seal(b"zero")?;
        let m1 = c_seal.seal(b"one")?;
        assert!(a_open.open(m1.seq, &m1.ciphertext).is_err());
        a_open.tolerate_loss();
        let m2 = c_seal.seal(b"two")?;
        assert_eq!(
            a_open.open(m2.seq, &m2.ciphertext),
            Err(CryptoError::ChannelPoisoned)
        );
        Ok(())
    }

    #[test]
    fn max_sequence_is_never_accepted() {
        let (_, (_, mut a_open)) = pair(1);
        a_open.next_seq = u64::MAX;
        assert!(matches!(
            a_open.open(u64::MAX, &[0u8; TAG_LEN]),
            Err(CryptoError::UnexpectedSeq { .. })
        ));
    }

    #[test]
    fn tampering_fails() -> Result<()> {
        let ((mut c_seal, _), _) = pair(1);
        let m = c_seal.seal(b"offer")?;

        // Flipped ciphertext byte, flipped tag byte, truncation, empty.
        let mut flipped = m.ciphertext.clone();
        flipped[0] ^= 1;
        let mut tag = m.ciphertext.clone();
        let last = tag.len() - 1;
        tag[last] ^= 1;
        let truncated = &m.ciphertext[..m.ciphertext.len() - 1];
        for bad in [&flipped[..], &tag[..], truncated, &[]] {
            let (_, (_, mut a_open)) = pair(1);
            assert_eq!(a_open.open(m.seq, bad), Err(CryptoError::DecryptFailed));
        }

        // Same bytes presented as the next sequence number (AAD and nonce bind seq).
        let (_, (_, mut a_open)) = pair(1);
        a_open.open(m.seq, &m.ciphertext)?;
        assert_eq!(
            a_open.open(1, &m.ciphertext),
            Err(CryptoError::DecryptFailed)
        );
        Ok(())
    }

    #[test]
    fn wrong_key_session_or_direction_fails() -> Result<()> {
        let ((mut c_seal, _), _) = pair(1);
        let m = c_seal.seal(b"offer")?;

        // Different shared secret.
        let (_, (_, mut a_open)) = pair(2);
        assert_eq!(
            a_open.open(m.seq, &m.ciphertext),
            Err(CryptoError::DecryptFailed)
        );

        // Reflection: the controller must not accept its own message back.
        let ((_, mut c_open), _) = pair(1);
        assert_eq!(
            c_open.open(m.seq, &m.ciphertext),
            Err(CryptoError::DecryptFailed)
        );

        // Same secret and messages, different session ID.
        let t = Transcript::new(&sid(6), b"req", b"acc")?;
        let a = SessionKeys::derive(&[1u8; 32], &t)?;
        let (_, mut a_open) = a.into_channel(Role::Agent);
        assert_eq!(
            a_open.open(m.seq, &m.ciphertext),
            Err(CryptoError::DecryptFailed)
        );
        Ok(())
    }

    #[test]
    fn size_limits() -> Result<()> {
        let ((mut c_seal, _), (_, mut a_open)) = pair(1);
        let m = c_seal.seal(&vec![0u8; MAX_PLAINTEXT_LEN])?;
        assert_eq!(a_open.open(m.seq, &m.ciphertext)?.len(), MAX_PLAINTEXT_LEN);
        assert!(matches!(
            c_seal.seal(&vec![0u8; MAX_PLAINTEXT_LEN + 1]),
            Err(CryptoError::TooLong { .. })
        ));
        let (_, (_, mut a_open)) = pair(1);
        assert!(matches!(
            a_open.open(0, &vec![0u8; MAX_PLAINTEXT_LEN + TAG_LEN + 1]),
            Err(CryptoError::TooLong { .. })
        ));
        Ok(())
    }

    #[test]
    fn sequence_exhaustion() {
        let ((mut c_seal, _), _) = pair(1);
        c_seal.next_seq = u64::MAX - 1;
        assert!(c_seal.seal(b"last").is_ok());
        assert_eq!(c_seal.seal(b"over"), Err(CryptoError::SequenceExhausted));
    }

    #[test]
    fn debug_does_not_print_keys() {
        let ((c_seal, c_open), _) = pair(1);
        let s = format!("{c_seal:?} {c_open:?}");
        assert!(!s.contains("key"));
    }
}
