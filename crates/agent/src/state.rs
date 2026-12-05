//! `state.toml`: the device ID the signaling server assigned, and the device
//! public key it was assigned to (`docs/stage2-agent-design.md` §4.1).
//!
//! Not secret. The public key is kept so that an ID left over from another
//! device key (the key file was deleted or replaced) is not reused.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::signal::DeviceIdStore;

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StateFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device_id: Option<String>,
    /// Hex of the 32-byte Ed25519 device public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device_pk: Option<String>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Persists the device ID next to the public key it belongs to.
#[derive(Debug)]
pub struct AgentState {
    path: PathBuf,
    device_pk_hex: String,
    device_id: Mutex<Option<String>>,
}

impl AgentState {
    /// Loads the state for `device_pk`. A device ID recorded for a different
    /// key is ignored (the next connection registers again).
    pub fn load(path: &Path, device_pk: &[u8; 32]) -> std::io::Result<Self> {
        let device_pk_hex = hex(device_pk);
        let file: StateFile = match std::fs::read_to_string(path) {
            Ok(t) => toml::from_str(&t).unwrap_or_else(|e| {
                tracing::warn!("ignoring unreadable state file {}: {e}", path.display());
                StateFile::default()
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => StateFile::default(),
            Err(e) => return Err(e),
        };
        let device_id = match (&file.device_id, &file.device_pk) {
            (Some(id), Some(pk)) if *pk == device_pk_hex => Some(id.clone()),
            (Some(_), _) => {
                tracing::warn!("stored device ID belongs to another device key; registering again");
                None
            }
            _ => None,
        };
        Ok(Self {
            path: path.to_owned(),
            device_pk_hex,
            device_id: Mutex::new(device_id),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<String>> {
        // Only ever replaced as a whole, so a poisoned lock holds a valid value.
        self.device_id
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl DeviceIdStore for AgentState {
    fn device_id(&self) -> Option<String> {
        self.lock().clone()
    }

    fn set_device_id(&self, id: Option<String>) -> std::io::Result<()> {
        let file = StateFile {
            device_id: id.clone(),
            device_pk: id.as_ref().map(|_| self.device_pk_hex.clone()),
        };
        let text = toml::to_string(&file).map_err(std::io::Error::other)?;
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        rapport_keystore::write_atomic(&self.path, text.as_bytes()).map_err(|e| match e {
            rapport_keystore::KeystoreError::Io(io) => io,
            other => std::io::Error::other(other.to_string()),
        })?;
        *self.lock() = id;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_key_binding() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.toml");
        let pk = [1u8; 32];
        let s = AgentState::load(&path, &pk).unwrap();
        assert_eq!(s.device_id(), None);
        s.set_device_id(Some("12345678903".into())).unwrap();
        assert_eq!(
            AgentState::load(&path, &pk).unwrap().device_id().as_deref(),
            Some("12345678903")
        );
        // Another key does not inherit the ID.
        assert_eq!(
            AgentState::load(&path, &[2u8; 32]).unwrap().device_id(),
            None
        );
        s.set_device_id(None).unwrap();
        assert_eq!(AgentState::load(&path, &pk).unwrap().device_id(), None);
    }

    #[test]
    fn garbage_file_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.toml");
        std::fs::write(&path, "not = [toml").unwrap();
        assert_eq!(
            AgentState::load(&path, &[1u8; 32]).unwrap().device_id(),
            None
        );
    }
}
