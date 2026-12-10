//! The controller key (`docs/stage2-client-design.md` §4.2): one Ed25519
//! key per OS user, generated on first use and kept in the
//! [`SecretStore`]. The agent process never sees it.

use rapport_crypto::IdentityKey;
use rapport_keystore::{KeystoreError, SecretName, SecretStore};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum KeyError {
    #[error(transparent)]
    Store(#[from] KeystoreError),
    /// The stored key cannot be used. Never replaced silently: the UI
    /// offers to generate a new one ([`regenerate`]).
    #[error("controller key: {0}")]
    Corrupt(#[from] rapport_crypto::CryptoError),
}

/// Loads the controller key, generating and storing one on first use.
/// A stored key that cannot be read is an error, not a reason to make a
/// new one: a new key is a new identity for every agent (trusted devices
/// from task 2.9 would have to be added again).
pub fn load_or_create(store: &dyn SecretStore) -> Result<IdentityKey, KeyError> {
    if let Some(bytes) = store.load(SecretName::ControllerKey)? {
        return Ok(IdentityKey::from_secret_bytes(&bytes)?);
    }
    create(store)
}

/// Replaces the controller key with a new one (the user asked to, after
/// [`KeyError::Corrupt`] or a storage error).
pub fn regenerate(store: &dyn SecretStore) -> Result<IdentityKey, KeyError> {
    create(store)
}

fn create(store: &dyn SecretStore) -> Result<IdentityKey, KeyError> {
    let key = IdentityKey::generate()?;
    store.store(SecretName::ControllerKey, &*key.to_secret_bytes())?;
    tracing::info!("generated a new controller key");
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rapport_keystore::MemoryStore;

    #[test]
    fn generated_once_then_reloaded() {
        let store = MemoryStore::default();
        let a = load_or_create(&store).unwrap();
        let b = load_or_create(&store).unwrap();
        assert_eq!(a.public_key(), b.public_key());
    }

    #[test]
    fn a_corrupt_key_is_kept_until_the_user_regenerates() {
        let store = MemoryStore::default();
        store.store(SecretName::ControllerKey, b"short").unwrap();
        assert!(matches!(load_or_create(&store), Err(KeyError::Corrupt(_))));
        // Still the corrupt bytes: nothing was overwritten.
        assert_eq!(
            store
                .load(SecretName::ControllerKey)
                .unwrap()
                .unwrap()
                .as_slice(),
            b"short"
        );
        let new = regenerate(&store).unwrap();
        assert_eq!(
            load_or_create(&store).unwrap().public_key(),
            new.public_key()
        );
    }
}
