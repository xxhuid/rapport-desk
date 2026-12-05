//! The agent's authentication secrets: the OPAQUE password record and the
//! TOTP second factor (`docs/stage2-agent-design.md` §4.1, §4.3).
//!
//! Everything goes through the [`SecretStore`]. "Used" state (the last TOTP
//! step, redeemed recovery codes) is saved *before* a code is accepted, so a
//! crash cannot make a code usable twice.

use std::sync::Arc;

use rapport_crypto::{PasswordRecord, PublicKey, RecoveryCodeHashes, TotpSecret, TotpVerifier};
use rapport_keystore::{KeystoreError, SecretName, SecretStore};
use rapport_session::establish::{SecondFactor, SecondFactorError};
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum AuthStoreError {
    #[error(transparent)]
    Store(#[from] KeystoreError),
    #[error("{0}")]
    Crypto(#[from] rapport_crypto::CryptoError),
    #[error("stored TOTP state is corrupt")]
    CorruptTotpState,
}

pub type Result<T> = std::result::Result<T, AuthStoreError>;

/// Loads the password record. A record made for another device key (the key
/// was replaced) is unusable: `None`, and the password must be set again.
pub fn load_password(
    store: &dyn SecretStore,
    agent_pk: &PublicKey,
) -> Result<Option<PasswordRecord>> {
    let Some(bytes) = store.load(SecretName::PasswordRecord)? else {
        return Ok(None);
    };
    let record = PasswordRecord::from_bytes(&bytes)?;
    if !record.is_for(agent_pk) {
        tracing::warn!("the stored password belongs to another device key; set it again");
        return Ok(None);
    }
    Ok(Some(record))
}

/// Registers `password` locally (OPAQUE client and server in this process)
/// and stores only the record. The password itself is not kept.
pub fn set_password(store: &dyn SecretStore, password: &[u8], agent_pk: &PublicKey) -> Result<()> {
    let record = PasswordRecord::register(password, agent_pk)?;
    store.store(SecretName::PasswordRecord, &record.to_bytes())?;
    Ok(())
}

const TOTP_STATE_VERSION: u8 = 1;

/// The last accepted TOTP step and the unused recovery code hashes.
#[derive(Clone)]
struct TotpState {
    last_used_step: Option<u64>,
    recovery: RecoveryCodeHashes,
}

impl TotpState {
    /// `version ‖ has_step ‖ step (u64 BE) ‖ recovery hashes`
    fn to_bytes(&self) -> Vec<u8> {
        let mut b = vec![TOTP_STATE_VERSION, u8::from(self.last_used_step.is_some())];
        b.extend_from_slice(&self.last_used_step.unwrap_or(0).to_be_bytes());
        b.extend_from_slice(&self.recovery.to_bytes());
        b
    }

    fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() < 10 || b[0] != TOTP_STATE_VERSION || b[1] > 1 {
            return Err(AuthStoreError::CorruptTotpState);
        }
        let step = u64::from_be_bytes(
            b[2..10]
                .try_into()
                .map_err(|_| AuthStoreError::CorruptTotpState)?,
        );
        let recovery = RecoveryCodeHashes::from_bytes(&b[10..])
            .map_err(|_| AuthStoreError::CorruptTotpState)?;
        Ok(Self {
            last_used_step: (b[1] == 1).then_some(step),
            recovery,
        })
    }
}

/// Turns TOTP on (or re-keys it): a new secret and new recovery codes.
/// Returns the secret (for the QR code) and the codes to show once.
pub fn enable_totp(store: &dyn SecretStore) -> Result<(TotpSecret, Vec<Zeroizing<String>>)> {
    let secret = TotpSecret::generate()?;
    let (codes, recovery) = RecoveryCodeHashes::generate(&secret)?;
    let state = TotpState {
        last_used_step: None,
        recovery,
    };
    // State first: a secret without matching recovery hashes would make the
    // old codes look valid for the new secret's key (they would not be, but
    // keep the pair consistent).
    store.store(SecretName::TotpState, &state.to_bytes())?;
    store.store(SecretName::TotpSecret, &*secret.to_bytes())?;
    Ok((secret, codes))
}

pub fn disable_totp(store: &dyn SecretStore) -> Result<()> {
    store.delete(SecretName::TotpSecret)?;
    store.delete(SecretName::TotpState)?;
    Ok(())
}

/// The agent's [`SecondFactor`], backed by the secret store.
pub struct StoredSecondFactor {
    store: Arc<dyn SecretStore>,
    secret: TotpSecret,
    state: TotpState,
}

impl std::fmt::Debug for StoredSecondFactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredSecondFactor")
            .field("recovery_codes_left", &self.state.recovery.remaining())
            .finish_non_exhaustive()
    }
}

impl StoredSecondFactor {
    /// `None` when TOTP is off.
    pub fn load(store: Arc<dyn SecretStore>) -> Result<Option<Self>> {
        let Some(secret) = store.load(SecretName::TotpSecret)? else {
            return Ok(None);
        };
        let secret = TotpSecret::from_bytes(&secret)?;
        let state = match store.load(SecretName::TotpState)? {
            Some(b) => TotpState::from_bytes(&b)?,
            // A secret without state is corrupt: never fall back to "no
            // codes used yet", which would allow reuse.
            None => return Err(AuthStoreError::CorruptTotpState),
        };
        Ok(Some(Self {
            store,
            secret,
            state,
        }))
    }

    pub fn recovery_codes_left(&self) -> usize {
        self.state.recovery.remaining()
    }

    /// Saves `next`, then makes it current. If saving fails the code is not
    /// accepted and the in-memory state stays as it was.
    fn commit(&mut self, next: TotpState) -> std::result::Result<(), SecondFactorError> {
        if let Err(e) = self.store.store(SecretName::TotpState, &next.to_bytes()) {
            tracing::error!("cannot save the TOTP state: {e}");
            return Err(SecondFactorError::LocalFault);
        }
        self.state = next;
        Ok(())
    }
}

/// A 6-digit TOTP code; anything else is treated as a recovery code.
fn looks_like_totp(code: &str) -> bool {
    let c = code.trim();
    c.len() == 6 && c.bytes().all(|b| b.is_ascii_digit())
}

impl SecondFactor for StoredSecondFactor {
    fn verify(&mut self, code: &str, now_s: u64) -> std::result::Result<(), SecondFactorError> {
        let mut next = self.state.clone();
        if looks_like_totp(code) {
            let mut v = TotpVerifier::new(self.secret.clone(), self.state.last_used_step);
            let step = v
                .verify(code.trim(), now_s)
                .map_err(|_| SecondFactorError::Invalid)?;
            next.last_used_step = Some(step);
        } else {
            next.recovery
                .redeem(&self.secret, code)
                .map_err(|_| SecondFactorError::Invalid)?;
            tracing::warn!(
                "a recovery code was used; {} left",
                next.recovery.remaining()
            );
        }
        self.commit(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rapport_crypto::IdentityKey;
    use rapport_keystore::MemoryStore;

    /// Reference TOTP code (RFC 6238, SHA-1, 30 s, 6 digits).
    fn code_at(secret: &TotpSecret, now_s: u64) -> String {
        use hmac::{KeyInit, Mac};
        let mut mac = hmac::Hmac::<sha1::Sha1>::new_from_slice(&*secret.to_bytes()).unwrap();
        mac.update(&(now_s / 30).to_be_bytes());
        let h = mac.finalize().into_bytes();
        let o = usize::from(h[h.len() - 1] & 0x0f);
        let bin = u32::from_be_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]) & 0x7fff_ffff;
        format!("{:06}", bin % 1_000_000)
    }

    struct FailingStore(MemoryStore, std::sync::atomic::AtomicBool);

    impl SecretStore for FailingStore {
        fn load(&self, n: SecretName) -> rapport_keystore::Result<Option<Zeroizing<Vec<u8>>>> {
            self.0.load(n)
        }
        fn store(&self, n: SecretName, v: &[u8]) -> rapport_keystore::Result<()> {
            if self.1.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(KeystoreError::Corrupt("test"));
            }
            self.0.store(n, v)
        }
        fn delete(&self, n: SecretName) -> rapport_keystore::Result<()> {
            self.0.delete(n)
        }
    }

    #[test]
    fn password_record_is_bound_to_the_device_key() {
        let store = MemoryStore::default();
        let a = IdentityKey::generate().unwrap().public_key();
        let b = IdentityKey::generate().unwrap().public_key();
        assert!(load_password(&store, &a).unwrap().is_none());
        set_password(&store, b"a long enough password", &a).unwrap();
        assert!(load_password(&store, &a).unwrap().is_some());
        assert!(load_password(&store, &b).unwrap().is_none());
        assert!(set_password(&store, b"", &a).is_err());
    }

    #[test]
    fn totp_codes_are_single_use_across_reloads() {
        let store: Arc<dyn SecretStore> = Arc::new(MemoryStore::default());
        assert!(StoredSecondFactor::load(store.clone()).unwrap().is_none());
        let (secret, _codes) = enable_totp(&*store).unwrap();
        let now = 1_800_000_000;
        let code = code_at(&secret, now);

        let mut sf = StoredSecondFactor::load(store.clone()).unwrap().unwrap();
        assert_eq!(
            sf.verify("000000", now).err(),
            (code != "000000").then_some(SecondFactorError::Invalid)
        );
        sf.verify(&code, now).unwrap();
        assert_eq!(sf.verify(&code, now), Err(SecondFactorError::Invalid));
        // A restart reads the saved step: still refused.
        let mut again = StoredSecondFactor::load(store).unwrap().unwrap();
        assert_eq!(again.verify(&code, now), Err(SecondFactorError::Invalid));
    }

    #[test]
    fn recovery_codes_are_single_use_across_reloads() {
        let store: Arc<dyn SecretStore> = Arc::new(MemoryStore::default());
        let (_secret, codes) = enable_totp(&*store).unwrap();
        let mut sf = StoredSecondFactor::load(store.clone()).unwrap().unwrap();
        assert_eq!(sf.recovery_codes_left(), 10);
        sf.verify(&codes[0].to_lowercase(), 0).unwrap();
        assert_eq!(sf.recovery_codes_left(), 9);
        assert_eq!(sf.verify(&codes[0], 0), Err(SecondFactorError::Invalid));
        let mut again = StoredSecondFactor::load(store).unwrap().unwrap();
        assert_eq!(again.recovery_codes_left(), 9);
        assert_eq!(again.verify(&codes[0], 0), Err(SecondFactorError::Invalid));
        again.verify(&codes[1], 0).unwrap();
        assert_eq!(
            again.verify("ABCDE-FGHJK", 0),
            Err(SecondFactorError::Invalid)
        );
    }

    #[test]
    fn save_failure_refuses_and_keeps_the_code_unused() {
        let store = Arc::new(FailingStore(MemoryStore::default(), false.into()));
        let (secret, codes) = enable_totp(&*store).unwrap();
        let now = 1_800_000_000;
        let code = code_at(&secret, now);
        let mut sf = StoredSecondFactor::load(store.clone()).unwrap().unwrap();
        store.1.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(sf.verify(&code, now), Err(SecondFactorError::LocalFault));
        assert_eq!(sf.verify(&codes[0], 0), Err(SecondFactorError::LocalFault));
        store.1.store(false, std::sync::atomic::Ordering::SeqCst);
        sf.verify(&code, now).unwrap();
        sf.verify(&codes[0], 0).unwrap();
    }

    #[test]
    fn missing_or_corrupt_state_is_an_error() {
        let store: Arc<dyn SecretStore> = Arc::new(MemoryStore::default());
        enable_totp(&*store).unwrap();
        store.store(SecretName::TotpState, &[1, 2]).unwrap();
        assert!(StoredSecondFactor::load(store.clone()).is_err());
        store.delete(SecretName::TotpState).unwrap();
        assert!(StoredSecondFactor::load(store.clone()).is_err());
        disable_totp(&*store).unwrap();
        assert!(StoredSecondFactor::load(store).unwrap().is_none());
    }

    #[test]
    fn state_round_trip() {
        let store = MemoryStore::default();
        let (secret, _) = enable_totp(&store).unwrap();
        let (_, recovery) = RecoveryCodeHashes::generate(&secret).unwrap();
        for step in [None, Some(0), Some(u64::MAX)] {
            let s = TotpState {
                last_used_step: step,
                recovery: recovery.clone(),
            };
            let back = TotpState::from_bytes(&s.to_bytes()).unwrap();
            assert_eq!(back.last_used_step, step);
            assert_eq!(back.recovery.to_bytes(), recovery.to_bytes());
        }
    }

    #[test]
    fn debug_hides_the_secret() {
        let store: Arc<dyn SecretStore> = Arc::new(MemoryStore::default());
        enable_totp(&*store).unwrap();
        let sf = StoredSecondFactor::load(store).unwrap().unwrap();
        let text = format!("{sf:?}");
        assert!(text.contains("recovery_codes_left"));
        assert!(!text.contains("secret"));
    }
}
