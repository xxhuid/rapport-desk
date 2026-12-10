//! The address book (`docs/stage2-client-design.md` §4.3): devices this
//! user connected to, with the agent key pinned at the first successful
//! login (`docs/protocol.md` §2.4).
//!
//! The whole book is **one** record in the [`SecretStore`], replaced
//! atomically. Not because keys are secret, but for integrity: another
//! user of the computer cannot change it, and a damaged book fails to
//! open instead of quietly losing a pinned key.
//!
//! Encoded with a message defined here, not in `proto/`: it never leaves
//! this computer, so it is not part of the protocol. `version` lets later
//! builds add fields compatibly.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use prost::Message;
use rapport_crypto::PublicKey;
use rapport_keystore::{KeystoreError, SecretName, SecretStore};
use thiserror::Error;

/// Most devices kept; the least recently used one makes room.
pub const MAX_ENTRIES: usize = 1000;
/// Longest note (task 2.11), in bytes.
pub const MAX_NOTE_LEN: usize = 256;
const FORMAT_VERSION: u32 = 1;

#[derive(Clone, PartialEq, Message)]
struct BookRecord {
    #[prost(uint32, tag = "1")]
    version: u32,
    #[prost(message, repeated, tag = "2")]
    entries: Vec<EntryRecord>,
}

#[derive(Clone, PartialEq, Message)]
struct EntryRecord {
    #[prost(string, tag = "1")]
    device_id: String,
    #[prost(bytes = "vec", tag = "2")]
    agent_pk: Vec<u8>,
    #[prost(bool, tag = "3")]
    totp: bool,
    #[prost(uint64, tag = "4")]
    last_connected_at_s: u64,
    #[prost(string, tag = "5")]
    note: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Canonical form (digits only).
    pub device_id: String,
    pub agent_pk: [u8; 32],
    /// A second-factor code was used last time: the UI opens its field.
    pub totp: bool,
    pub last_connected_at_s: u64,
    /// The user's name for the device (task 2.11).
    pub note: String,
}

#[derive(Debug, Error)]
pub enum BookError {
    #[error(transparent)]
    Store(#[from] KeystoreError),
    /// Present but unreadable: an error, never treated as an empty book
    /// (that would drop every pinned key).
    #[error("address book is damaged: {0}")]
    Corrupt(&'static str),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AddressBook {
    entries: Vec<Entry>,
}

impl AddressBook {
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn get(&self, device_id: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.device_id == device_id)
    }

    /// The pinned agent key of `device_id`, if it was seen before.
    pub fn pinned(&self, device_id: &str) -> Option<PublicKey> {
        // A stored key always parsed when it was written (`decode` checks).
        self.get(device_id)
            .and_then(|e| PublicKey::from_bytes(&e.agent_pk).ok())
    }

    /// Records a successful login. `agent_pk` must come from
    /// `ControllerAuthenticated::agent_pk` (proven by OPAQUE), never from
    /// `ConnectAccept`. Replaces a key the user confirmed changing.
    ///
    /// Entries are kept in order of use, most recent last, so eviction
    /// does not depend on the wall clock.
    pub fn record_login(&mut self, device_id: &str, agent_pk: &PublicKey, totp: bool, now_s: u64) {
        let note = match self.entries.iter().position(|e| e.device_id == device_id) {
            Some(i) => self.entries.remove(i).note,
            None => {
                if self.entries.len() >= MAX_ENTRIES {
                    // Least recently used first. Its pin is lost: the next
                    // login to it is a first contact again.
                    let gone = self.entries.remove(0);
                    tracing::warn!(
                        "address book full: forgot {} and its pinned key",
                        gone.device_id
                    );
                }
                String::new()
            }
        };
        self.entries.push(Entry {
            device_id: device_id.to_owned(),
            agent_pk: agent_pk.to_bytes(),
            totp,
            last_connected_at_s: now_s,
            note,
        });
    }

    fn encode(&self) -> Vec<u8> {
        BookRecord {
            version: FORMAT_VERSION,
            entries: self
                .entries
                .iter()
                .map(|e| EntryRecord {
                    device_id: e.device_id.clone(),
                    agent_pk: e.agent_pk.to_vec(),
                    totp: e.totp,
                    last_connected_at_s: e.last_connected_at_s,
                    note: e.note.clone(),
                })
                .collect(),
        }
        .encode_to_vec()
    }

    fn decode(bytes: &[u8]) -> Result<Self, BookError> {
        let r = BookRecord::decode(bytes).map_err(|_| BookError::Corrupt("not decodable"))?;
        if r.version == 0 || r.version > FORMAT_VERSION {
            return Err(BookError::Corrupt("unknown format version"));
        }
        if r.entries.len() > MAX_ENTRIES {
            return Err(BookError::Corrupt("too many entries"));
        }
        let mut seen = std::collections::HashSet::new();
        let entries = r
            .entries
            .into_iter()
            .map(|e| {
                if !seen.insert(e.device_id.clone()) {
                    // Two pins for one device: which one is trusted?
                    return Err(BookError::Corrupt("device listed twice"));
                }
                let agent_pk: [u8; 32] = e
                    .agent_pk
                    .as_slice()
                    .try_into()
                    .map_err(|_| BookError::Corrupt("agent key is not 32 bytes"))?;
                PublicKey::from_bytes(&agent_pk)
                    .map_err(|_| BookError::Corrupt("agent key is invalid"))?;
                if rapport_protocol::device_id::DeviceId::parse(&e.device_id)
                    .map_or(true, |d| d.as_str() != e.device_id)
                {
                    return Err(BookError::Corrupt("device ID is invalid"));
                }
                if e.note.len() > MAX_NOTE_LEN {
                    return Err(BookError::Corrupt("note too long"));
                }
                Ok(Entry {
                    device_id: e.device_id,
                    agent_pk,
                    totp: e.totp,
                    last_connected_at_s: e.last_connected_at_s,
                    note: e.note,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { entries })
    }
}

/// The stored address book, read and written under one lock per process.
#[derive(Clone)]
pub struct BookStore {
    store: Arc<dyn SecretStore>,
    lock: Arc<Mutex<()>>,
}

impl BookStore {
    pub fn new(store: Arc<dyn SecretStore>) -> Self {
        Self {
            store,
            lock: Arc::default(),
        }
    }

    fn guard(&self) -> MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn load(&self) -> Result<AddressBook, BookError> {
        let _g = self.guard();
        self.load_locked()
    }

    fn load_locked(&self) -> Result<AddressBook, BookError> {
        match self.store.load(SecretName::AddressBook)? {
            Some(bytes) => AddressBook::decode(&bytes),
            None => Ok(AddressBook::default()),
        }
    }

    /// Reads, changes and writes the book as one step.
    pub fn update(&self, f: impl FnOnce(&mut AddressBook)) -> Result<(), BookError> {
        let _g = self.guard();
        let mut book = self.load_locked()?;
        f(&mut book);
        self.store.store(SecretName::AddressBook, &book.encode())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rapport_crypto::IdentityKey;
    use rapport_keystore::MemoryStore;

    const ID: &str = "12345678903";

    fn pk() -> PublicKey {
        IdentityKey::generate().unwrap().public_key()
    }

    fn device(n: u64) -> String {
        rapport_protocol::device_id::DeviceId::from_body(&format!("1{n:09}"))
            .unwrap()
            .as_str()
            .to_owned()
    }

    #[test]
    fn round_trips_through_the_store() {
        let books = BookStore::new(Arc::new(MemoryStore::default()));
        assert!(books.load().unwrap().entries().is_empty());
        let key = pk();
        books
            .update(|b| b.record_login(ID, &key, true, 100))
            .unwrap();
        let book = books.load().unwrap();
        assert_eq!(book.pinned(ID), Some(key));
        let e = book.get(ID).unwrap();
        assert!(e.totp);
        assert_eq!(e.last_connected_at_s, 100);
        assert!(book.pinned("98765432109").is_none());
    }

    #[test]
    fn a_confirmed_new_key_replaces_the_old_one() {
        let mut book = AddressBook::default();
        book.record_login(ID, &pk(), false, 1);
        let new = pk();
        book.record_login(ID, &new, false, 2);
        assert_eq!(book.entries().len(), 1);
        assert_eq!(book.pinned(ID), Some(new));
    }

    #[test]
    fn a_full_book_drops_the_least_recently_used_device() {
        let mut book = AddressBook::default();
        let key = pk();
        for n in 0..MAX_ENTRIES as u64 {
            // Timestamps run backwards (a clock set far ahead, then
            // corrected): order of use decides, not the clock.
            book.record_login(&device(n), &key, false, 1_000_000 - n);
        }
        // Device 0 is used again; device 1 is now the least recent.
        book.record_login(&device(0), &key, false, 5);
        book.record_login(&device(5000), &key, false, 0);
        assert_eq!(book.entries().len(), MAX_ENTRIES);
        assert!(book.get(&device(1)).is_none());
        assert!(book.get(&device(0)).is_some());
        assert!(book.get(&device(2)).is_some());
        assert!(book.get(&device(5000)).is_some());
        // And it still encodes and decodes.
        assert_eq!(AddressBook::decode(&book.encode()).unwrap(), book);
    }

    #[test]
    fn damaged_books_are_errors_not_empty() {
        let store = Arc::new(MemoryStore::default());
        let books = BookStore::new(store.clone());
        store
            .store(SecretName::AddressBook, b"\xff\xff\xff")
            .unwrap();
        assert!(matches!(books.load(), Err(BookError::Corrupt(_))));
        // An update does not overwrite it either.
        assert!(books.update(|_| {}).is_err());

        let bad = |e: EntryRecord| {
            BookRecord {
                version: 1,
                entries: vec![e],
            }
            .encode_to_vec()
        };
        let good = EntryRecord {
            device_id: ID.into(),
            agent_pk: pk().to_bytes().to_vec(),
            ..Default::default()
        };
        assert!(AddressBook::decode(&bad(good.clone())).is_ok());
        for e in [
            EntryRecord {
                agent_pk: vec![1; 31],
                ..good.clone()
            },
            EntryRecord {
                device_id: "12345678904".into(),
                ..good.clone()
            },
            EntryRecord {
                device_id: "123 4567 8903".into(),
                ..good.clone()
            },
            EntryRecord {
                note: "x".repeat(MAX_NOTE_LEN + 1),
                ..good.clone()
            },
        ] {
            assert!(AddressBook::decode(&bad(e)).is_err());
        }
        let twice = BookRecord {
            version: 1,
            entries: vec![good.clone(), good.clone()],
        };
        assert!(AddressBook::decode(&twice.encode_to_vec()).is_err());
        let future = BookRecord {
            version: FORMAT_VERSION + 1,
            entries: Vec::new(),
        };
        assert!(AddressBook::decode(&future.encode_to_vec()).is_err());
    }
}
