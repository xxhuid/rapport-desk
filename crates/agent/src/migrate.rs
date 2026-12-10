//! One-time move of the data from the pre-step-5 location
//! (`%LOCALAPPDATA%\Rapport\agent\`) to the program directory
//! (`docs/stage2-agent-design.md` §4.1).
//!
//! The two may be on different drives, so it is copy → check → delete:
//! 1. copy everything into a staging folder next to the target;
//! 2. open the device key from the copy with the same protection and
//!    compare it with the original (same user, DPAPI user scope; the extra
//!    entropy depends on the secret's name, not its path);
//! 3. move the staging content into place, then delete the old folder.
//!
//! A power cut leaves at most two copies, never none: the old folder is
//! deleted last, and a leftover staging folder is discarded and redone.
//! The device key stays the same, so the device ID does too.

use std::path::Path;

use rapport_keystore::{KeystoreError, SecretName, SecretStore};
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::paths::AgentPaths;

#[derive(Debug, Error)]
pub enum MigrateError {
    #[error("{path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error(transparent)]
    Store(#[from] KeystoreError),
    #[error("the copied device key does not match the original; the old data was kept")]
    Mismatch,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing to move.
    NotNeeded,
    Moved,
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> MigrateError + '_ {
    move |source| MigrateError::Io {
        path: path.display().to_string(),
        source,
    }
}

/// Opens a secret store on a directory.
pub type OpenStore<'a> = dyn Fn(&Path) -> Result<Box<dyn SecretStore>, KeystoreError> + 'a;

fn has_identity(p: &AgentPaths) -> bool {
    p.state_file().exists()
        || p.secrets_dir()
            .join(format!("{}.bin", SecretName::DeviceKey.as_str()))
            .exists()
}

/// Moves `legacy` to `target` if `target` has no identity yet and `legacy`
/// has one. `open` opens a secret store on a directory (the real
/// protection in the agent, a test one in the tests).
pub fn migrate(
    legacy: &AgentPaths,
    target: &AgentPaths,
    open: &OpenStore<'_>,
) -> Result<Outcome, MigrateError> {
    if legacy.dir() == target.dir() {
        return Ok(Outcome::NotNeeded);
    }
    let staging = target.dir().with_extension("migrating");
    let verified = staging.join(VERIFIED);
    if verified.exists() {
        // An earlier attempt was cut off while moving a checked copy into
        // place: the target may hold only part of it, so `has_identity`
        // must not end the migration here. Finish moving.
        finish(legacy, target, &staging)?;
        return Ok(Outcome::Moved);
    }
    if has_identity(target) || !has_identity(legacy) {
        return Ok(Outcome::NotNeeded);
    }
    if staging.exists() {
        // An earlier attempt stopped while copying; the original is intact.
        std::fs::remove_dir_all(&staging).map_err(io(&staging))?;
    }
    copy_dir(legacy.dir(), &staging)?;

    let staged = AgentPaths::new(&staging);
    let original = open(&legacy.secrets_dir())?.load(SecretName::DeviceKey)?;
    let copy = open(&staged.secrets_dir())?.load(SecretName::DeviceKey)?;
    let same = match (&original, &copy) {
        (Some(a), Some(b)) => bool::from(a.as_slice().ct_eq(b.as_slice())),
        (None, None) => true,
        _ => false,
    };
    if !same {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(MigrateError::Mismatch);
    }
    std::fs::write(&verified, b"").map_err(io(&verified))?;
    finish(legacy, target, &staging)?;
    Ok(Outcome::Moved)
}

/// Marks a staging copy that was checked and may be moved into place.
const VERIFIED: &str = ".verified";

/// Moves a checked staging copy into `target`, then removes the staging
/// folder (marker last) and the old folder. Safe to run again after a
/// power cut at any point.
fn finish(legacy: &AgentPaths, target: &AgentPaths, staging: &Path) -> Result<(), MigrateError> {
    std::fs::create_dir_all(target.dir()).map_err(io(target.dir()))?;
    for entry in std::fs::read_dir(staging).map_err(io(staging))? {
        let entry = entry.map_err(io(staging))?;
        if entry.file_name() == VERIFIED {
            continue;
        }
        let to = target.dir().join(entry.file_name());
        if to.is_dir() {
            std::fs::remove_dir_all(&to).map_err(io(&to))?;
        }
        std::fs::rename(entry.path(), &to).map_err(io(&to))?;
    }
    std::fs::remove_dir_all(staging).map_err(io(staging))?;
    // The data is in place now: a folder that cannot be deleted (a file
    // held open elsewhere) is left behind, not a reason to stop the agent.
    if legacy.dir().exists()
        && let Err(e) = std::fs::remove_dir_all(legacy.dir())
    {
        tracing::warn!(
            "cannot delete the old data folder {}: {e}",
            legacy.dir().display()
        );
    }
    // `%LOCALAPPDATA%\Rapport` too, if nothing else is left in it.
    if let Some(parent) = legacy.dir().parent() {
        let _ = std::fs::remove_dir(parent);
    }
    Ok(())
}

fn copy_dir(from: &Path, to: &Path) -> Result<(), MigrateError> {
    std::fs::create_dir_all(to).map_err(io(to))?;
    for entry in std::fs::read_dir(from).map_err(io(from))? {
        let entry = entry.map_err(io(from))?;
        let src = entry.path();
        let dst = to.join(entry.file_name());
        let kind = entry.file_type().map_err(io(&src))?;
        if kind.is_dir() {
            copy_dir(&src, &dst)?;
        } else if kind.is_file() {
            std::fs::copy(&src, &dst).map_err(io(&src))?;
        }
        // Links are not ours: skipped.
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rapport_keystore::{FileStore, Protector};
    use zeroize::Zeroizing;

    /// XOR "protection": enough to check that the copy opens.
    struct Xor;

    impl Protector for Xor {
        fn scope(&self) -> u8 {
            1
        }
        fn protect(&self, p: &[u8], _: &[u8]) -> rapport_keystore::Result<Vec<u8>> {
            Ok(p.iter().map(|b| b ^ 0x5A).collect())
        }
        fn unprotect(&self, b: &[u8], _: &[u8]) -> rapport_keystore::Result<Zeroizing<Vec<u8>>> {
            Ok(Zeroizing::new(b.iter().map(|b| b ^ 0x5A).collect()))
        }
    }

    fn open(dir: &Path) -> Result<Box<dyn SecretStore>, KeystoreError> {
        Ok(Box::new(FileStore::new(dir, Box::new(Xor))))
    }

    fn legacy_with_identity(root: &Path) -> AgentPaths {
        let legacy = AgentPaths::new(root.join("Local").join("Rapport").join("agent"));
        std::fs::create_dir_all(legacy.dir()).unwrap();
        open(&legacy.secrets_dir())
            .unwrap()
            .store(SecretName::DeviceKey, &[7; 32])
            .unwrap();
        std::fs::write(legacy.state_file(), "device_id = \"x\"\n").unwrap();
        std::fs::write(legacy.config_file(), "signal_urls = []\n").unwrap();
        legacy
    }

    #[test]
    fn moves_everything_and_removes_the_old_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let legacy = legacy_with_identity(tmp.path());
        let target = AgentPaths::new(tmp.path().join("D").join("data").join("machine"));
        assert_eq!(migrate(&legacy, &target, &open).unwrap(), Outcome::Moved);
        assert!(!legacy.dir().exists());
        assert!(!tmp.path().join("Local").join("Rapport").exists());
        let key = open(&target.secrets_dir())
            .unwrap()
            .load(SecretName::DeviceKey)
            .unwrap()
            .unwrap();
        assert_eq!(key.as_slice(), &[7; 32]);
        assert!(target.state_file().exists() && target.config_file().exists());
        // Second run: nothing to do.
        assert_eq!(
            migrate(&legacy, &target, &open).unwrap(),
            Outcome::NotNeeded
        );
    }

    #[test]
    fn an_existing_identity_is_never_overwritten() {
        let tmp = tempfile::tempdir().unwrap();
        let legacy = legacy_with_identity(tmp.path());
        let target = AgentPaths::new(tmp.path().join("new"));
        std::fs::create_dir_all(target.dir()).unwrap();
        std::fs::write(target.state_file(), "device_id = \"y\"\n").unwrap();
        assert_eq!(
            migrate(&legacy, &target, &open).unwrap(),
            Outcome::NotNeeded
        );
        assert!(legacy.dir().exists(), "old data untouched");
    }

    #[test]
    fn a_leftover_staging_folder_is_redone() {
        let tmp = tempfile::tempdir().unwrap();
        let legacy = legacy_with_identity(tmp.path());
        let target = AgentPaths::new(tmp.path().join("new").join("machine"));
        let staging = target.dir().with_extension("migrating");
        std::fs::create_dir_all(staging.join("secrets")).unwrap();
        std::fs::write(staging.join("secrets").join("device-key.bin"), b"junk").unwrap();
        assert_eq!(migrate(&legacy, &target, &open).unwrap(), Outcome::Moved);
        assert!(!staging.exists());
    }

    #[test]
    fn a_move_cut_off_half_way_is_finished() {
        // Power cut after `secrets\` reached the target but before
        // `state.toml` did: the target already "has an identity", yet the
        // checked copy must still be moved in completely.
        let tmp = tempfile::tempdir().unwrap();
        let legacy = legacy_with_identity(tmp.path());
        let target = AgentPaths::new(tmp.path().join("new").join("machine"));
        let staging = target.dir().with_extension("migrating");
        copy_dir(legacy.dir(), &staging).unwrap();
        std::fs::write(staging.join(VERIFIED), b"").unwrap();
        std::fs::create_dir_all(target.dir()).unwrap();
        std::fs::rename(staging.join("secrets"), target.secrets_dir()).unwrap();
        assert!(has_identity(&target) && !target.state_file().exists());

        assert_eq!(migrate(&legacy, &target, &open).unwrap(), Outcome::Moved);
        assert!(target.state_file().exists() && target.config_file().exists());
        assert!(!staging.exists() && !legacy.dir().exists());
        let key = open(&target.secrets_dir())
            .unwrap()
            .load(SecretName::DeviceKey)
            .unwrap()
            .unwrap();
        assert_eq!(key.as_slice(), &[7; 32]);
    }

    #[test]
    fn a_copy_that_does_not_open_keeps_the_original() {
        let tmp = tempfile::tempdir().unwrap();
        let legacy = legacy_with_identity(tmp.path());
        let target = AgentPaths::new(tmp.path().join("new"));
        // A store that reads something else for the copy.
        let other = |dir: &Path| -> Result<Box<dyn SecretStore>, KeystoreError> {
            let s = rapport_keystore::MemoryStore::default();
            if !dir.starts_with(tmp.path().join("Local")) {
                s.store(SecretName::DeviceKey, &[8; 32])?;
            } else {
                s.store(SecretName::DeviceKey, &[7; 32])?;
            }
            Ok(Box::new(s))
        };
        assert!(matches!(
            migrate(&legacy, &target, &other),
            Err(MigrateError::Mismatch)
        ));
        assert!(legacy.dir().exists());
        assert!(!has_identity(&target));
    }
}
