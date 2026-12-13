//! Secret storage for Rapport (`docs/stage2-agent-design.md` §4.2,
//! `docs/security.md` §5.3).
//!
//! A [`SecretStore`] keeps a small, fixed set of named secrets. The file
//! store writes one file per secret under a directory, each protected by a
//! platform [`Protector`] (Windows: DPAPI, user scope in stage 2, machine
//! scope from stage 3) and replaced atomically, so a crash never leaves half
//! a file behind.
//!
//! File format: `b"RPS1"` ‖ format version (1 byte) ‖ scope (1 byte) ‖
//! protected blob. The scope byte lets the stage 3 migration recognise
//! user-scope files.
//!
//! Secrets never pass through `Debug` or error messages.
//!
//! The crate also owns the rest of the local data that agent and controller
//! share (`docs/stage2-client-design.md` §12 decision 2): where the data
//! directory is ([`data_dir`]), its folder permissions ([`acl`]) and the
//! daily log files ([`logging`]).

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use thiserror::Error;
use zeroize::Zeroizing;

pub mod acl;
pub mod data_dir;
#[cfg(windows)]
mod dpapi;
pub mod logging;

/// The secrets Rapport stores. A closed set: names are never built from
/// input, so they cannot point outside the store's directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretName {
    /// Agent device key (Ed25519 secret key).
    DeviceKey,
    /// OPAQUE registration record and server key (`PasswordRecord`).
    PasswordRecord,
    /// TOTP secret, last used time step and recovery code hashes: one
    /// record, so they are always replaced together.
    Totp,
    /// Controller key (Ed25519 secret key), per OS user.
    ControllerKey,
    /// The controller's address book: device IDs and their pinned agent
    /// keys (`docs/stage2-client-design.md` §4.3). Not secret, but stored
    /// here for integrity: another user cannot swap a pinned key.
    AddressBook,
    /// The agent's controller list write counter
    /// (`docs/stage2-trusted-devices-design.md` §3.2): kept here so an old
    /// copy of the signed list cannot be put back.
    ControllerListCounter,
}

impl SecretName {
    pub const ALL: [SecretName; 6] = [
        SecretName::DeviceKey,
        SecretName::PasswordRecord,
        SecretName::Totp,
        SecretName::ControllerKey,
        SecretName::AddressBook,
        SecretName::ControllerListCounter,
    ];

    /// File stem; also part of the protection entropy.
    pub fn as_str(self) -> &'static str {
        match self {
            SecretName::DeviceKey => "device-key",
            SecretName::PasswordRecord => "password",
            SecretName::Totp => "totp",
            SecretName::ControllerKey => "controller-key",
            SecretName::AddressBook => "address-book",
            SecretName::ControllerListCounter => "controller-list-counter",
        }
    }

    /// Binds a protected blob to its name: a file copied over another
    /// secret's file does not decrypt.
    fn entropy(self) -> Vec<u8> {
        let mut e = b"rapport/v1/secret/".to_vec();
        e.extend_from_slice(self.as_str().as_bytes());
        e
    }
}

#[derive(Debug, Error)]
pub enum KeystoreError {
    #[error("secret storage is not supported on this platform yet")]
    Unsupported,
    #[error("secret storage I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("stored secret {0} is corrupt or was not written by this store")]
    Corrupt(&'static str),
    #[error("stored secret {0} uses protection scope {1}, this store uses {2}")]
    WrongScope(&'static str, u8, u8),
    #[error("platform protection failed (OS error {0})")]
    Platform(u32),
}

pub type Result<T> = std::result::Result<T, KeystoreError>;

pub trait SecretStore: Send + Sync {
    /// `Ok(None)` when the secret was never stored.
    fn load(&self, name: SecretName) -> Result<Option<Zeroizing<Vec<u8>>>>;
    fn store(&self, name: SecretName, value: &[u8]) -> Result<()>;
    /// Deleting a secret that does not exist is not an error.
    fn delete(&self, name: SecretName) -> Result<()>;
}

/// Encrypts and authenticates data at rest. `entropy` must match between
/// `protect` and `unprotect`.
pub trait Protector: Send + Sync {
    /// Written into the file header (see the module docs).
    fn scope(&self) -> u8;
    fn protect(&self, plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>>;
    fn unprotect(&self, blob: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
}

/// Protection scopes stored in the file header.
pub mod scope {
    /// Windows DPAPI, current user (stage 2).
    pub const DPAPI_USER: u8 = 1;
    /// Windows DPAPI, local machine, SYSTEM-only ACL (stage 3).
    pub const DPAPI_MACHINE: u8 = 2;
}

const MAGIC: &[u8; 4] = b"RPS1";
const FORMAT_VERSION: u8 = 1;
const HEADER_LEN: usize = MAGIC.len() + 2;

/// One protected file per secret in `dir`.
pub struct FileStore {
    dir: PathBuf,
    protector: Box<dyn Protector>,
}

impl std::fmt::Debug for FileStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileStore")
            .field("dir", &self.dir)
            .field("scope", &self.protector.scope())
            .finish()
    }
}

impl FileStore {
    pub fn new(dir: impl Into<PathBuf>, protector: Box<dyn Protector>) -> Self {
        Self {
            dir: dir.into(),
            protector,
        }
    }

    /// The store for the current OS user (stage 2: DPAPI user scope).
    pub fn for_current_user(dir: impl Into<PathBuf>) -> Result<Self> {
        #[cfg(windows)]
        {
            Ok(Self::new(dir, Box::new(dpapi::Dpapi::user())))
        }
        #[cfg(not(windows))]
        {
            let _ = dir.into();
            Err(KeystoreError::Unsupported)
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path(&self, name: SecretName) -> PathBuf {
        self.dir.join(format!("{}.bin", name.as_str()))
    }
}

impl SecretStore for FileStore {
    fn load(&self, name: SecretName) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let bytes = match fs::read(self.path(name)) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if bytes.len() < HEADER_LEN
            || &bytes[..MAGIC.len()] != MAGIC
            || bytes[MAGIC.len()] != FORMAT_VERSION
        {
            return Err(KeystoreError::Corrupt(name.as_str()));
        }
        let stored_scope = bytes[MAGIC.len() + 1];
        if stored_scope != self.protector.scope() {
            return Err(KeystoreError::WrongScope(
                name.as_str(),
                stored_scope,
                self.protector.scope(),
            ));
        }
        self.protector
            .unprotect(&bytes[HEADER_LEN..], &name.entropy())
            .map(Some)
            .map_err(|e| match e {
                KeystoreError::Platform(_) => KeystoreError::Corrupt(name.as_str()),
                other => other,
            })
    }

    fn store(&self, name: SecretName, value: &[u8]) -> Result<()> {
        let blob = self.protector.protect(value, &name.entropy())?;
        let mut file = Vec::with_capacity(HEADER_LEN + blob.len());
        file.extend_from_slice(MAGIC);
        file.push(FORMAT_VERSION);
        file.push(self.protector.scope());
        file.extend_from_slice(&blob);
        fs::create_dir_all(&self.dir)?;
        write_atomic(&self.path(name), &file)
    }

    fn delete(&self, name: SecretName) -> Result<()> {
        match fs::remove_file(self.path(name)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
}

/// Writes to a temporary file, flushes it to disk, then renames it over
/// `path` (on Windows `std::fs::rename` replaces the target via
/// `MoveFileExW(MOVEFILE_REPLACE_EXISTING)`).
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// In-memory store for tests.
#[derive(Default)]
pub struct MemoryStore {
    secrets: Mutex<HashMap<SecretName, Zeroizing<Vec<u8>>>>,
}

impl std::fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MemoryStore([REDACTED])")
    }
}

impl MemoryStore {
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<SecretName, Zeroizing<Vec<u8>>>> {
        // A panic while holding the lock cannot leave the map half-updated
        // (every operation is a single insert/remove), so poisoning is moot.
        self.secrets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl SecretStore for MemoryStore {
    fn load(&self, name: SecretName) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self.map().get(&name).cloned())
    }

    fn store(&self, name: SecretName, value: &[u8]) -> Result<()> {
        self.map().insert(name, Zeroizing::new(value.to_vec()));
        Ok(())
    }

    fn delete(&self, name: SecretName) -> Result<()> {
        self.map().remove(&name);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stand-in for DPAPI: XOR "encryption" plus an entropy check, enough
    /// to test the file handling on every platform.
    struct TestProtector(u8);

    impl Protector for TestProtector {
        fn scope(&self) -> u8 {
            self.0
        }
        fn protect(&self, plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>> {
            let mut out =
                vec![u8::try_from(entropy.len()).map_err(|_| KeystoreError::Platform(1))?];
            out.extend_from_slice(entropy);
            out.extend(plaintext.iter().map(|b| b ^ 0x5a));
            Ok(out)
        }
        fn unprotect(&self, blob: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
            let n = usize::from(*blob.first().ok_or(KeystoreError::Platform(2))?);
            if blob.get(1..=n) != Some(entropy) {
                return Err(KeystoreError::Platform(3));
            }
            Ok(Zeroizing::new(
                blob[1 + n..].iter().map(|b| b ^ 0x5a).collect(),
            ))
        }
    }

    fn file_store(dir: &Path, scope: u8) -> FileStore {
        FileStore::new(dir.join("secrets"), Box::new(TestProtector(scope)))
    }

    fn exercise(store: &dyn SecretStore) {
        assert!(store.load(SecretName::DeviceKey).unwrap().is_none());
        store.store(SecretName::DeviceKey, b"first").unwrap();
        store.store(SecretName::DeviceKey, b"second").unwrap();
        store.store(SecretName::Totp, b"totp").unwrap();
        assert_eq!(
            &**store.load(SecretName::DeviceKey).unwrap().unwrap(),
            b"second"
        );
        assert_eq!(&**store.load(SecretName::Totp).unwrap().unwrap(), b"totp");
        store.delete(SecretName::DeviceKey).unwrap();
        store.delete(SecretName::DeviceKey).unwrap();
        assert!(store.load(SecretName::DeviceKey).unwrap().is_none());
    }

    #[test]
    fn memory_store_round_trip() {
        exercise(&MemoryStore::default());
    }

    #[test]
    fn file_store_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let store = file_store(dir.path(), 9);
        exercise(&store);
        // No temporary file is left behind.
        for entry in fs::read_dir(store.dir()).unwrap() {
            let name = entry.unwrap().file_name();
            assert!(!name.to_string_lossy().ends_with(".tmp"), "{name:?}");
        }
    }

    #[test]
    fn swapped_files_do_not_decrypt() {
        let dir = tempfile::tempdir().unwrap();
        let store = file_store(dir.path(), 9);
        store.store(SecretName::DeviceKey, b"device").unwrap();
        fs::copy(
            store.path(SecretName::DeviceKey),
            store.path(SecretName::ControllerKey),
        )
        .unwrap();
        assert!(matches!(
            store.load(SecretName::ControllerKey),
            Err(KeystoreError::Corrupt("controller-key"))
        ));
    }

    #[test]
    fn corrupt_header_and_wrong_scope_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let store = file_store(dir.path(), 9);
        store.store(SecretName::ControllerKey, b"state").unwrap();
        let other = file_store(dir.path(), 8);
        assert!(matches!(
            other.load(SecretName::ControllerKey),
            Err(KeystoreError::WrongScope("controller-key", 9, 8))
        ));
        for bad in [&b""[..], b"RPS", b"XXXX\x01\x09abc", b"RPS1\x02\x09abc"] {
            fs::write(store.path(SecretName::ControllerKey), bad).unwrap();
            assert!(matches!(
                store.load(SecretName::ControllerKey),
                Err(KeystoreError::Corrupt(_))
            ));
        }
    }

    #[test]
    fn names_are_distinct_file_stems() {
        for (i, a) in SecretName::ALL.iter().enumerate() {
            assert!(
                a.as_str()
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'-')
            );
            for b in &SecretName::ALL[i + 1..] {
                assert_ne!(a.as_str(), b.as_str());
            }
        }
    }

    #[test]
    fn debug_output_hides_secrets() {
        let m = MemoryStore::default();
        m.store(SecretName::DeviceKey, b"topsecret").unwrap();
        assert!(!format!("{m:?}").contains("topsecret"));
    }

    #[cfg(not(windows))]
    #[test]
    fn current_user_store_is_unsupported_off_windows() {
        assert!(matches!(
            FileStore::for_current_user("/tmp/x"),
            Err(KeystoreError::Unsupported)
        ));
    }
}
