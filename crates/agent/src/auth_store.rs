//! The agent's authentication secrets: the OPAQUE password record and the
//! TOTP second factor (`docs/stage2-agent-design.md` §4.1, §4.3).
//!
//! Everything goes through the [`SecretStore`]. "Used" state (the last TOTP
//! step, redeemed recovery codes) is saved *before* a code is accepted, so a
//! crash cannot make a code usable twice; and it is re-read for every check,
//! so concurrent sessions cannot use one code twice either.

use std::fs::{File, OpenOptions};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use rapport_crypto::totp::TOTP_SECRET_LEN;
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
    #[error("cannot lock the TOTP state: {0}")]
    Lock(std::io::Error),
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
/// and stores only the record. The password itself is not kept. Callers
/// pass it NFC-normalized (`rapport_crypto::password::normalize`).
pub fn set_password(store: &dyn SecretStore, password: &[u8], agent_pk: &PublicKey) -> Result<()> {
    let record = PasswordRecord::register(password, agent_pk)?;
    store.store(SecretName::PasswordRecord, &record.to_bytes())?;
    Ok(())
}

const TOTP_RECORD_VERSION: u8 = 1;

/// Serializes every read-check-write of the TOTP record in this process
/// (security review H1): two sessions must never both act on the same old
/// copy.
static TOTP_LOCK: Mutex<()> = Mutex::new(());

/// The lock file shared with other processes on the same data directory
/// (`dev-setup` while the agent runs; review R1). Unset in unit tests.
static LOCK_FILE: OnceLock<PathBuf> = OnceLock::new();

/// Makes every TOTP change also take an exclusive lock on `path`, so a
/// second process (`dev-setup`) and the agent cannot overwrite each
/// other's record. Call once at startup, before the first TOTP access.
pub fn use_lock_file(path: PathBuf) {
    if LOCK_FILE.set(path).is_err() {
        tracing::debug!("TOTP lock file already set");
    }
}

/// How long to wait for another process's TOTP change (milliseconds in
/// practice). Bounded: a stuck process must not stall the agent's main
/// loop (security review L3); timing out is a local fault.
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

fn lock_with_timeout(f: &File) -> Result<()> {
    let deadline = std::time::Instant::now() + LOCK_WAIT;
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(AuthStoreError::Lock(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "another process holds the TOTP lock",
                )));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(AuthStoreError::Lock(e)),
        }
    }
}

/// Held while the TOTP record is read, checked and written.
struct TotpGuard {
    // Dropped first: closing the file releases the process lock.
    _file: Option<File>,
    _mutex: MutexGuard<'static, ()>,
}

fn totp_lock() -> Result<TotpGuard> {
    // The guarded data is `()`: a panic elsewhere leaves nothing broken.
    let mutex = TOTP_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let file = match LOCK_FILE.get() {
        Some(path) => {
            let f = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(path)
                .map_err(AuthStoreError::Lock)?;
            lock_with_timeout(&f)?;
            Some(f)
        }
        None => None,
    };
    Ok(TotpGuard {
        _file: file,
        _mutex: mutex,
    })
}

/// The TOTP secret, the last accepted step and the unused recovery code
/// hashes, stored as one record so they are always replaced together
/// (security review L2).
struct TotpRecord {
    secret: TotpSecret,
    last_used_step: Option<u64>,
    recovery: RecoveryCodeHashes,
}

impl TotpRecord {
    /// `version ‖ secret (20) ‖ has_step ‖ step (u64 BE) ‖ recovery hashes`
    fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut b = Zeroizing::new(Vec::with_capacity(HEADER_LEN + 320));
        b.push(TOTP_RECORD_VERSION);
        b.extend_from_slice(&*self.secret.to_bytes());
        b.push(u8::from(self.last_used_step.is_some()));
        b.extend_from_slice(&self.last_used_step.unwrap_or(0).to_be_bytes());
        b.extend_from_slice(&self.recovery.to_bytes());
        b
    }

    fn from_bytes(b: &[u8]) -> Result<Self> {
        let corrupt = || AuthStoreError::CorruptTotpState;
        if b.len() < HEADER_LEN || b[0] != TOTP_RECORD_VERSION {
            return Err(corrupt());
        }
        let secret = TotpSecret::from_bytes(&b[1..1 + TOTP_SECRET_LEN]).map_err(|_| corrupt())?;
        let rest = &b[1 + TOTP_SECRET_LEN..];
        let has_step = match rest[0] {
            0 => false,
            1 => true,
            _ => return Err(corrupt()),
        };
        let step = u64::from_be_bytes(rest[1..9].try_into().map_err(|_| corrupt())?);
        let recovery = RecoveryCodeHashes::from_bytes(&rest[9..]).map_err(|_| corrupt())?;
        Ok(Self {
            secret,
            last_used_step: has_step.then_some(step),
            recovery,
        })
    }

    fn load(store: &dyn SecretStore) -> Result<Option<Self>> {
        match store.load(SecretName::Totp)? {
            Some(b) => Self::from_bytes(&b).map(Some),
            None => Ok(None),
        }
    }
}

const HEADER_LEN: usize = 1 + TOTP_SECRET_LEN + 1 + 8;

/// Turns TOTP on (or re-keys it): a new secret and new recovery codes,
/// written in one step. Returns the secret (for the QR code) and the codes
/// to show once. `dev-setup` only; the settings page confirms a code first
/// ([`enable_totp_with`]).
#[cfg_attr(not(feature = "dev-setup"), allow(dead_code))]
pub fn enable_totp(store: &dyn SecretStore) -> Result<(TotpSecret, Vec<Zeroizing<String>>)> {
    let secret = TotpSecret::generate()?;
    let codes = enable_totp_with(store, &secret, None)?;
    Ok((secret, codes))
}

/// Turns TOTP on with `secret`, which the user has already proved to have
/// set up by entering a code for `used_step` (that code stays used). New
/// recovery codes replace any old ones; returns them to show once.
pub fn enable_totp_with(
    store: &dyn SecretStore,
    secret: &TotpSecret,
    used_step: Option<u64>,
) -> Result<Vec<Zeroizing<String>>> {
    let (codes, recovery) = RecoveryCodeHashes::generate(secret)?;
    let record = TotpRecord {
        secret: secret.clone(),
        last_used_step: used_step,
        recovery,
    };
    let _lock = totp_lock()?;
    store.store(SecretName::Totp, &record.to_bytes())?;
    Ok(codes)
}

/// New recovery codes for the TOTP secret in use; the old ones stop
/// working. `Ok(None)` when TOTP is off.
pub fn regenerate_recovery_codes(
    store: &dyn SecretStore,
) -> Result<Option<Vec<Zeroizing<String>>>> {
    let _lock = totp_lock()?;
    let Some(mut record) = TotpRecord::load(store)? else {
        return Ok(None);
    };
    let (codes, recovery) = RecoveryCodeHashes::generate(&record.secret)?;
    record.recovery = recovery;
    store.store(SecretName::Totp, &record.to_bytes())?;
    Ok(Some(codes))
}

pub fn disable_totp(store: &dyn SecretStore) -> Result<()> {
    let _lock = totp_lock()?;
    store.delete(SecretName::Totp)?;
    Ok(())
}

/// Whether TOTP is on and how many recovery codes are left.
pub fn totp_status(store: &dyn SecretStore) -> Result<Option<usize>> {
    let _lock = totp_lock()?;
    Ok(TotpRecord::load(store)?.map(|r| r.recovery.remaining()))
}

/// The agent's [`SecondFactor`]. Holds no state of its own: every check
/// reads the record from the store, under [`TOTP_LOCK`], and writes the
/// new state back before accepting. Any number of instances can exist.
pub struct StoredSecondFactor {
    store: Arc<dyn SecretStore>,
    used: Option<CodeUsed>,
}

/// What an accepted code was (for the audit log).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeUsed {
    Totp,
    /// A recovery code; this many are left.
    Recovery {
        left: usize,
    },
}

impl std::fmt::Debug for StoredSecondFactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoredSecondFactor")
    }
}

impl StoredSecondFactor {
    /// `None` when TOTP is off. A corrupt record is an error, never "off".
    pub fn load(store: Arc<dyn SecretStore>) -> Result<Option<Self>> {
        if totp_status(&*store)?.is_none() {
            return Ok(None);
        }
        Ok(Some(Self { store, used: None }))
    }

    /// The last code accepted, if any.
    pub fn used(&self) -> Option<CodeUsed> {
        self.used
    }
}

/// A 6-digit TOTP code; anything else is treated as a recovery code.
fn looks_like_totp(code: &str) -> bool {
    let c = code.trim();
    c.len() == 6 && c.bytes().all(|b| b.is_ascii_digit())
}

impl SecondFactor for StoredSecondFactor {
    fn verify(&mut self, code: &str, now_s: u64) -> std::result::Result<(), SecondFactorError> {
        let _lock = match totp_lock() {
            Ok(l) => l,
            Err(e) => {
                tracing::error!("{e}");
                return Err(SecondFactorError::LocalFault);
            }
        };
        let mut record = match TotpRecord::load(&*self.store) {
            Ok(Some(r)) => r,
            // Turned off since the session began, or unreadable: refuse.
            Ok(None) => {
                tracing::error!("TOTP was turned off during the attempt");
                return Err(SecondFactorError::LocalFault);
            }
            Err(e) => {
                tracing::error!("cannot read the TOTP state: {e}");
                return Err(SecondFactorError::LocalFault);
            }
        };
        if looks_like_totp(code) {
            let mut v = TotpVerifier::new(record.secret.clone(), record.last_used_step);
            let step = v
                .verify(code.trim(), now_s)
                .map_err(|_| SecondFactorError::Invalid)?;
            record.last_used_step = Some(step);
        } else {
            record
                .recovery
                .redeem(&record.secret, code)
                .map_err(|_| SecondFactorError::Invalid)?;
        }
        // Saved before the code is accepted (design §4.3).
        if let Err(e) = self.store.store(SecretName::Totp, &record.to_bytes()) {
            tracing::error!("cannot save the TOTP state: {e}");
            return Err(SecondFactorError::LocalFault);
        }
        if looks_like_totp(code) {
            self.used = Some(CodeUsed::Totp);
        } else {
            let left = record.recovery.remaining();
            tracing::warn!("a recovery code was used; {left} left");
            self.used = Some(CodeUsed::Recovery { left });
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;
    use rapport_crypto::IdentityKey;
    use rapport_keystore::MemoryStore;

    /// Reference TOTP code (RFC 6238, SHA-1, 30 s, 6 digits).
    pub(crate) fn code_at(secret: &TotpSecret, now_s: u64) -> String {
        use hmac::{KeyInit, Mac};
        let mut mac = hmac::Hmac::<sha1::Sha1>::new_from_slice(&*secret.to_bytes()).unwrap();
        mac.update(&(now_s / 30).to_be_bytes());
        let h = mac.finalize().into_bytes();
        let o = usize::from(h[h.len() - 1] & 0x0f);
        let bin = u32::from_be_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]) & 0x7fff_ffff;
        format!("{:06}", bin % 1_000_000)
    }

    /// Fails writes (and optionally reads) on demand.
    #[derive(Default)]
    struct FlakyStore {
        inner: MemoryStore,
        fail_store: AtomicBool,
        fail_load: AtomicBool,
    }

    impl SecretStore for FlakyStore {
        fn load(&self, n: SecretName) -> rapport_keystore::Result<Option<Zeroizing<Vec<u8>>>> {
            if self.fail_load.load(Ordering::SeqCst) {
                return Err(KeystoreError::Corrupt("test"));
            }
            self.inner.load(n)
        }
        fn store(&self, n: SecretName, v: &[u8]) -> rapport_keystore::Result<()> {
            if self.fail_store.load(Ordering::SeqCst) {
                return Err(KeystoreError::Corrupt("test"));
            }
            self.inner.store(n, v)
        }
        fn delete(&self, n: SecretName) -> rapport_keystore::Result<()> {
            self.inner.delete(n)
        }
    }

    const NOW: u64 = 1_800_000_000;

    fn left(store: &dyn SecretStore) -> usize {
        totp_status(store).unwrap().unwrap()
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
        let code = code_at(&secret, NOW);
        let wrong = if code == "000000" { "111111" } else { "000000" };

        let mut sf = StoredSecondFactor::load(store.clone()).unwrap().unwrap();
        assert_eq!(sf.verify(wrong, NOW), Err(SecondFactorError::Invalid));
        sf.verify(&code, NOW).unwrap();
        assert_eq!(sf.verify(&code, NOW), Err(SecondFactorError::Invalid));
        let mut again = StoredSecondFactor::load(store).unwrap().unwrap();
        assert_eq!(again.verify(&code, NOW), Err(SecondFactorError::Invalid));
    }

    #[test]
    fn concurrent_instances_cannot_reuse_a_totp_code() {
        // Review H1, case 1: both loaded before the code was used.
        let store: Arc<dyn SecretStore> = Arc::new(MemoryStore::default());
        let (secret, _) = enable_totp(&*store).unwrap();
        let mut x = StoredSecondFactor::load(store.clone()).unwrap().unwrap();
        let mut y = StoredSecondFactor::load(store.clone()).unwrap().unwrap();
        let code = code_at(&secret, NOW);
        x.verify(&code, NOW).unwrap();
        assert_eq!(y.verify(&code, NOW), Err(SecondFactorError::Invalid));
    }

    #[test]
    fn concurrent_instances_cannot_revive_a_recovery_code() {
        // Review H1, case 2: Y redeeming R2 must not write back R1.
        let store: Arc<dyn SecretStore> = Arc::new(MemoryStore::default());
        let (_, codes) = enable_totp(&*store).unwrap();
        let mut x = StoredSecondFactor::load(store.clone()).unwrap().unwrap();
        let mut y = StoredSecondFactor::load(store.clone()).unwrap().unwrap();
        x.verify(&codes[0], NOW).unwrap();
        y.verify(&codes[1], NOW).unwrap();
        assert_eq!(left(&*store), 8);
        assert_eq!(x.verify(&codes[0], NOW), Err(SecondFactorError::Invalid));
        assert_eq!(y.verify(&codes[0], NOW), Err(SecondFactorError::Invalid));
    }

    #[test]
    fn concurrent_threads_accept_a_code_once() {
        let store: Arc<dyn SecretStore> = Arc::new(MemoryStore::default());
        let (secret, _) = enable_totp(&*store).unwrap();
        let code = code_at(&secret, NOW);
        let accepted: usize = std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let store = store.clone();
                    let code = code.clone();
                    s.spawn(move || {
                        let mut sf = StoredSecondFactor::load(store).unwrap().unwrap();
                        usize::from(sf.verify(&code, NOW).is_ok())
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).sum()
        });
        assert_eq!(accepted, 1);
    }

    #[test]
    fn rekeying_applies_to_running_instances() {
        // `dev-setup totp on` while the agent runs: the old instance uses
        // the new secret and codes at once, never the old ones.
        let store: Arc<dyn SecretStore> = Arc::new(MemoryStore::default());
        let (old_secret, old_codes) = enable_totp(&*store).unwrap();
        let mut sf = StoredSecondFactor::load(store.clone()).unwrap().unwrap();
        let (new_secret, new_codes) = enable_totp(&*store).unwrap();
        assert_eq!(
            sf.verify(&old_codes[0], NOW),
            Err(SecondFactorError::Invalid)
        );
        let old = code_at(&old_secret, NOW);
        let new = code_at(&new_secret, NOW);
        if old != new {
            assert_eq!(sf.verify(&old, NOW), Err(SecondFactorError::Invalid));
        }
        sf.verify(&new, NOW).unwrap();
        sf.verify(&new_codes[0], NOW).unwrap();
        // Turned off meanwhile: a local fault, not "invalid".
        disable_totp(&*store).unwrap();
        assert_eq!(
            sf.verify(&new_codes[1], NOW),
            Err(SecondFactorError::LocalFault)
        );
    }

    #[test]
    fn recovery_codes_are_single_use_across_reloads() {
        let store: Arc<dyn SecretStore> = Arc::new(MemoryStore::default());
        let (_secret, codes) = enable_totp(&*store).unwrap();
        let mut sf = StoredSecondFactor::load(store.clone()).unwrap().unwrap();
        assert_eq!(left(&*store), 10);
        sf.verify(&codes[0].to_lowercase(), 0).unwrap();
        assert_eq!(left(&*store), 9);
        assert_eq!(sf.verify(&codes[0], 0), Err(SecondFactorError::Invalid));
        let mut again = StoredSecondFactor::load(store.clone()).unwrap().unwrap();
        assert_eq!(again.verify(&codes[0], 0), Err(SecondFactorError::Invalid));
        again.verify(&codes[1], 0).unwrap();
        assert_eq!(
            again.verify("ABCDE-FGHJK", 0),
            Err(SecondFactorError::Invalid)
        );
        assert_eq!(left(&*store), 8);
    }

    #[test]
    fn store_failures_refuse_and_keep_the_code_unused() {
        let store = Arc::new(FlakyStore::default());
        let (secret, codes) = enable_totp(&*store).unwrap();
        let code = code_at(&secret, NOW);
        let mut sf = StoredSecondFactor::load(store.clone()).unwrap().unwrap();
        store.fail_store.store(true, Ordering::SeqCst);
        assert_eq!(sf.verify(&code, NOW), Err(SecondFactorError::LocalFault));
        assert_eq!(sf.verify(&codes[0], 0), Err(SecondFactorError::LocalFault));
        store.fail_store.store(false, Ordering::SeqCst);
        store.fail_load.store(true, Ordering::SeqCst);
        assert_eq!(sf.verify(&code, NOW), Err(SecondFactorError::LocalFault));
        store.fail_load.store(false, Ordering::SeqCst);
        sf.verify(&code, NOW).unwrap();
        sf.verify(&codes[0], 0).unwrap();
    }

    #[test]
    fn corrupt_record_is_an_error_not_off() {
        let store: Arc<dyn SecretStore> = Arc::new(MemoryStore::default());
        enable_totp(&*store).unwrap();
        let good = store.load(SecretName::Totp).unwrap().unwrap();
        for bad in [
            vec![],
            vec![1, 2],
            vec![9; good.len()],
            good[..good.len() - 1].to_vec(),
        ] {
            store.store(SecretName::Totp, &bad).unwrap();
            assert!(StoredSecondFactor::load(store.clone()).is_err());
        }
        let mut flag = good.to_vec();
        flag[1 + TOTP_SECRET_LEN] = 2;
        store.store(SecretName::Totp, &flag).unwrap();
        assert!(StoredSecondFactor::load(store.clone()).is_err());
        disable_totp(&*store).unwrap();
        assert!(StoredSecondFactor::load(store).unwrap().is_none());
    }

    #[test]
    fn record_round_trip() {
        let secret = TotpSecret::generate().unwrap();
        let (_, recovery) = RecoveryCodeHashes::generate(&secret).unwrap();
        for step in [None, Some(0), Some(u64::MAX)] {
            let r = TotpRecord {
                secret: secret.clone(),
                last_used_step: step,
                recovery: recovery.clone(),
            };
            let back = TotpRecord::from_bytes(&r.to_bytes()).unwrap();
            assert_eq!(back.last_used_step, step);
            assert_eq!(*back.secret.to_bytes(), *secret.to_bytes());
            assert_eq!(back.recovery.to_bytes(), recovery.to_bytes());
        }
    }

    #[test]
    fn debug_hides_everything() {
        let store: Arc<dyn SecretStore> = Arc::new(MemoryStore::default());
        enable_totp(&*store).unwrap();
        let sf = StoredSecondFactor::load(store).unwrap().unwrap();
        assert_eq!(format!("{sf:?}"), "StoredSecondFactor");
    }

    #[test]
    fn the_lock_file_excludes_another_holder_for_a_bounded_time() {
        // Review R1/L3: a second handle (as another process would have)
        // waits, then gives up instead of blocking forever.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("totp.lock");
        let open = || {
            OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&path)
                .unwrap()
        };
        let first = open();
        lock_with_timeout(&first).unwrap();
        let second = open();
        let t0 = std::time::Instant::now();
        assert!(matches!(
            lock_with_timeout(&second),
            Err(AuthStoreError::Lock(_))
        ));
        assert!(t0.elapsed() >= LOCK_WAIT);
        drop(first);
        lock_with_timeout(&second).unwrap();
    }
}
