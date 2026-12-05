//! The device key (`docs/protocol.md` §2.1): generated on first start and
//! kept in the [`SecretStore`].

use rapport_crypto::IdentityKey;
use rapport_keystore::{SecretName, SecretStore};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error(transparent)]
    Store(#[from] rapport_keystore::KeystoreError),
    #[error("device key: {0}")]
    Crypto(#[from] rapport_crypto::CryptoError),
}

/// Loads the device key, generating and storing one on first use.
///
/// A stored key that cannot be read is an error, never silently replaced:
/// a new key is a new identity, and every controller that pinned the old
/// one would see "device identity changed" (`docs/protocol.md` §2.4).
pub fn load_or_create(store: &dyn SecretStore) -> Result<IdentityKey, IdentityError> {
    if let Some(bytes) = store.load(SecretName::DeviceKey)? {
        return Ok(IdentityKey::from_secret_bytes(&bytes)?);
    }
    let key = IdentityKey::generate()?;
    store.store(SecretName::DeviceKey, &*key.to_secret_bytes())?;
    tracing::info!("generated a new device key");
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
        assert_eq!(a.public_key().to_bytes(), b.public_key().to_bytes());
    }

    #[test]
    fn corrupt_key_is_an_error() {
        let store = MemoryStore::default();
        store.store(SecretName::DeviceKey, b"short").unwrap();
        assert!(load_or_create(&store).is_err());
    }
}
