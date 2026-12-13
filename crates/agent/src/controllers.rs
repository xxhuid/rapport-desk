//! The agent's controller list (`docs/stage2-trusted-devices-design.md` §3):
//! trusted devices (no password, DEVICE authentication) and the allow list
//! (only listed controllers may connect at all), in one signed file.
//!
//! * `controllers.json` holds `{ "body": hex, "sig": hex }`. The body is
//!   JSON; the signature is the device key's over
//!   `"rapport/v1/controller-list" ‖ body` (§3.2).
//! * Every write increments `counter`, also kept in the [`SecretStore`]
//!   (DPAPI): a file put back from an older copy does not load (rollback).
//! * A list that does not verify gives nobody password-free access and
//!   switches the allow list off (decision 4): the owner must not be locked
//!   out of an unattended computer, and the trusted entries are the part
//!   an attacker would want. It is kept on disk until the owner resets it.
//!
//! [`RecentControllers`] remembers the last controllers that tried, so the
//! owner can add one to the allow list from a remote session (§3.6).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rapport_crypto::identity::{
    MAX_CONTROLLER_LIST_LEN, PUBLIC_KEY_LEN, sign_controller_list, verify_controller_list,
};
use rapport_crypto::{IdentityKey, PublicKey, Signature};
use rapport_keystore::{SecretName, SecretStore, write_atomic};
use rapport_protocol::audit;
use serde::{Deserialize, Serialize};
use thiserror::Error;

type Pk = [u8; PUBLIC_KEY_LEN];

/// Entries in the list at most (§3.1); more are refused, never evicted.
pub const MAX_ENTRIES: usize = 32;
/// A name shown for a controller, in characters.
pub const MAX_NAME_CHARS: usize = 64;
/// Files larger than this are not parsed.
pub const MAX_FILE_BYTES: u64 = 2 * MAX_CONTROLLER_LIST_LEN as u64 + 1024;
/// Trusted devices unused this long are removed (`[trust] expire_days`).
pub const DEFAULT_EXPIRE_DAYS: u32 = 90;
pub const MIN_EXPIRE_DAYS: u32 = 7;
pub const MAX_EXPIRE_DAYS: u32 = 365;
/// Controllers remembered by [`RecentControllers`].
pub const MAX_RECENT: usize = 20;
const FORMAT_VERSION: u32 = 1;
const DAY_S: u64 = 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// May use DEVICE authentication: no password.
    Trusted,
    /// Passes the allow list; still needs the password.
    Allowed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddedHow {
    LocalConfirm,
    SelfJoin,
    LocalAdd,
}

/// One controller (§3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// The controller key, hex.
    pub pk: String,
    pub level: Level,
    pub name: String,
    /// As the signaling server gave it when added: display only.
    pub device_id: String,
    pub added_at_s: u64,
    pub added_how: AddedHow,
    /// Last successful authentication with this key, any method.
    pub last_used_at_s: u64,
    /// Stage 3 (graded permissions); empty means full control.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub max_permissions: Vec<String>,
}

impl Entry {
    fn key(&self) -> Option<Pk> {
        unhex32(&self.pk)
    }

    /// For audit records.
    pub fn peer(&self) -> audit::Peer {
        let pk = self.key().unwrap_or([0; PUBLIC_KEY_LEN]);
        audit::Peer::new(&self.device_id, &pk, None, None)
    }
}

/// The signed part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    format_version: u32,
    /// This device's key, hex: a list made for another key does not load.
    agent_pk: String,
    counter: u64,
    /// "Only listed controllers may connect".
    allowlist: bool,
    /// "Controllers may add themselves to the trusted devices".
    self_join: bool,
    entries: Vec<Entry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    body: String,
    sig: String,
}

/// Why the stored list is not used (audit `controller_list_invalid`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvalidReason {
    /// The file or the counter could not be read.
    Unreadable,
    TooLarge,
    Malformed,
    BadSignature,
    /// Made for another device key.
    OtherDevice,
    /// Older or newer than the counter allows: put back from a copy, or
    /// the counter was lost.
    RolledBack,
    /// The counter says a list was written, but there is no file.
    Missing,
}

enum State {
    Valid(Body),
    Invalid(InvalidReason),
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ListError {
    #[error("the controller list is invalid ({0:?})")]
    Invalid(InvalidReason),
    #[error("the controller list is full")]
    Full,
    #[error("no such controller")]
    NotFound,
    // For the settings IPC (task 2.9 step 3); tested here already.
    #[allow(dead_code)]
    #[error("not while a remote session is active")]
    RemoteSessionActive,
    // For the settings IPC (task 2.9 step 3); tested here already.
    #[allow(dead_code)]
    #[error("self-join needs the verification code (TOTP) turned on")]
    TotpRequired,
    #[error("the device ID is not valid")]
    BadDeviceId,
    #[error("cannot save the controller list: {0}")]
    Io(String),
}

/// The canonical form of a device ID, or [`ListError::BadDeviceId`]: it
/// comes from the signaling server and lands in the signed list, so an
/// oversized one must not fill the list (review of PR #72, M1).
fn canonical_id(device_id: &str) -> Result<String, ListError> {
    rapport_protocol::device_id::DeviceId::parse(device_id)
        .map(|d| d.as_str().to_owned())
        .map_err(|_| ListError::BadDeviceId)
}

/// What [`ControllerList::add_trusted`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Added {
    New,
    /// It was `Allowed`; now `Trusted`.
    Upgraded,
    /// Nothing to do.
    AlreadyTrusted,
}

/// What the rules for switching options need to know (§3.7).
#[allow(dead_code)] // The settings IPC (task 2.9 step 3).
#[derive(Debug, Clone, Copy)]
pub struct OptionContext {
    pub totp_enabled: bool,
    pub remote_session_active: bool,
}

/// A copy of the list for the settings page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub invalid: Option<InvalidReason>,
    pub allowlist: bool,
    pub self_join: bool,
    pub entries: Vec<Entry>,
}

/// The list, loaded once and kept in memory; every change is written
/// before it takes effect.
pub struct ControllerList {
    /// `None`: kept in memory only (tests).
    path: Option<PathBuf>,
    key: Arc<IdentityKey>,
    store: Arc<dyn SecretStore>,
    expire_days: u32,
    state: Mutex<State>,
}

impl ControllerList {
    /// Loads the list. A missing file with no counter is an empty list.
    pub fn open(
        path: &Path,
        key: Arc<IdentityKey>,
        store: Arc<dyn SecretStore>,
        expire_days: u32,
    ) -> Self {
        let state = match load(path, &key.public_key(), &*store) {
            Ok(body) => State::Valid(body),
            Err(reason) => {
                tracing::warn!("controller list not used: {reason:?}");
                State::Invalid(reason)
            }
        };
        Self {
            path: Some(path.to_owned()),
            key,
            store,
            expire_days: expire_days.clamp(MIN_EXPIRE_DAYS, MAX_EXPIRE_DAYS),
            state: Mutex::new(state),
        }
    }

    /// An empty list that is never written (tests).
    #[cfg(test)]
    pub fn memory(key: Arc<IdentityKey>) -> Self {
        let agent_pk = audit::hex(&key.public_key().to_bytes());
        Self {
            path: None,
            key,
            store: Arc::new(rapport_keystore::MemoryStore::default()),
            expire_days: DEFAULT_EXPIRE_DAYS,
            state: Mutex::new(State::Valid(Body {
                format_version: FORMAT_VERSION,
                agent_pk,
                counter: 0,
                allowlist: false,
                self_join: false,
                entries: Vec::new(),
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Why the stored list is not used, if it is not.
    pub fn invalid(&self) -> Option<InvalidReason> {
        match &*self.lock() {
            State::Valid(_) => None,
            State::Invalid(r) => Some(*r),
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        match &*self.lock() {
            State::Valid(b) => Snapshot {
                invalid: None,
                allowlist: b.allowlist,
                self_join: b.self_join,
                entries: b.entries.clone(),
            },
            State::Invalid(r) => Snapshot {
                invalid: Some(*r),
                allowlist: false,
                self_join: false,
                entries: Vec::new(),
            },
        }
    }

    /// The stored key of a trusted controller: what DEVICE authentication
    /// verifies against (never the one in the request).
    pub fn trusted_key(&self, pk: &Pk) -> Option<PublicKey> {
        let State::Valid(b) = &*self.lock() else {
            return None;
        };
        b.entries
            .iter()
            .filter(|e| e.level == Level::Trusted)
            .filter_map(Entry::key)
            .find(|k| k == pk)
            .and_then(|k| PublicKey::from_bytes(&k).ok())
    }

    /// The allow list (protocol §6.2 step 3): off, or `pk` is listed.
    /// An invalid list counts as off (decision 4).
    pub fn allows(&self, pk: &Pk) -> bool {
        match &*self.lock() {
            State::Valid(b) => !b.allowlist || find(b, pk).is_some(),
            State::Invalid(_) => true,
        }
    }

    pub fn self_join(&self) -> bool {
        matches!(&*self.lock(), State::Valid(b) if b.self_join)
    }

    /// Writes `change` to a copy of the list, saves it, then keeps it.
    fn update<T>(
        &self,
        change: impl FnOnce(&mut Body) -> Result<T, ListError>,
    ) -> Result<T, ListError> {
        let mut state = self.lock();
        let body = match &*state {
            State::Valid(b) => b,
            State::Invalid(r) => return Err(ListError::Invalid(*r)),
        };
        let mut next = body.clone();
        let out = change(&mut next)?;
        next.counter = body.counter.saturating_add(1);
        if let Some(path) = &self.path {
            save(path, &self.key, &*self.store, &next)?;
        }
        *state = State::Valid(next);
        Ok(out)
    }

    /// Adds `pk` as trusted, or upgrades an `Allowed` entry (§3.3).
    pub fn add_trusted(
        &self,
        pk: &Pk,
        name: &str,
        device_id: &str,
        how: AddedHow,
        now_s: u64,
    ) -> Result<Added, ListError> {
        if let State::Valid(b) = &*self.lock()
            && find(b, pk).is_some_and(|i| b.entries[i].level == Level::Trusted)
        {
            return Ok(Added::AlreadyTrusted);
        }
        let device_id = canonical_id(device_id)?;
        let name = clean_name(name, &device_id);
        self.update(|b| match find(b, pk) {
            Some(i) => {
                let e = &mut b.entries[i];
                e.level = Level::Trusted;
                e.added_at_s = now_s;
                e.added_how = how;
                Ok(Added::Upgraded)
            }
            None => {
                if b.entries.len() >= MAX_ENTRIES {
                    return Err(ListError::Full);
                }
                b.entries.push(Entry {
                    pk: audit::hex(pk),
                    level: Level::Trusted,
                    name,
                    device_id,
                    added_at_s: now_s,
                    added_how: how,
                    last_used_at_s: now_s,
                    max_permissions: Vec::new(),
                });
                Ok(Added::New)
            }
        })
    }

    // For the settings IPC (task 2.9 step 3); tested here already.
    #[allow(dead_code)]
    /// Adds `pk` to the allow list (`Allowed`; a trusted entry stays).
    pub fn add_allowed(
        &self,
        pk: &Pk,
        name: &str,
        device_id: &str,
        now_s: u64,
    ) -> Result<(), ListError> {
        let device_id = canonical_id(device_id)?;
        let name = clean_name(name, &device_id);
        self.update(|b| {
            if find(b, pk).is_some() {
                return Ok(());
            }
            if b.entries.len() >= MAX_ENTRIES {
                return Err(ListError::Full);
            }
            b.entries.push(Entry {
                pk: audit::hex(pk),
                level: Level::Allowed,
                name,
                device_id,
                added_at_s: now_s,
                added_how: AddedHow::LocalAdd,
                last_used_at_s: 0,
                max_permissions: Vec::new(),
            });
            Ok(())
        })
    }

    /// Removes `pk`; returns the entry that was removed.
    pub fn remove(&self, pk: &Pk) -> Result<Entry, ListError> {
        self.update(|b| match find(b, pk) {
            Some(i) => Ok(b.entries.remove(i)),
            None => Err(ListError::NotFound),
        })
    }

    // For the settings IPC (task 2.9 step 3); tested here already.
    #[allow(dead_code)]
    /// Removes every trusted entry (allowed ones stay); returns them.
    pub fn remove_all_trusted(&self) -> Result<Vec<Entry>, ListError> {
        self.update(|b| {
            let (gone, kept) = b.entries.drain(..).partition(|e| e.level == Level::Trusted);
            b.entries = kept;
            Ok(gone)
        })
    }

    // For the settings IPC (task 2.9 step 3); tested here already.
    #[allow(dead_code)]
    pub fn rename(&self, pk: &Pk, name: &str) -> Result<(), ListError> {
        self.update(|b| match find(b, pk) {
            Some(i) => {
                let fallback = b.entries[i].device_id.clone();
                b.entries[i].name = clean_name(name, &fallback);
                Ok(())
            }
            None => Err(ListError::NotFound),
        })
    }

    /// Records a successful authentication by `pk` (any method). Not an
    /// error when `pk` is not listed.
    pub fn touch(&self, pk: &Pk, now_s: u64) -> Result<(), ListError> {
        if !matches!(&*self.lock(), State::Valid(b) if find(b, pk).is_some()) {
            return Ok(());
        }
        self.update(|b| {
            if let Some(i) = find(b, pk) {
                b.entries[i].last_used_at_s = now_s;
            }
            Ok(())
        })
    }

    /// Removes trusted entries unused for `expire_days` (§3.5); returns
    /// them. Allowed entries do not expire.
    pub fn expire(&self, now_s: u64) -> Result<Vec<Entry>, ListError> {
        let limit = u64::from(self.expire_days) * DAY_S;
        let stale = |e: &Entry| {
            let used = e.last_used_at_s.max(e.added_at_s);
            e.level == Level::Trusted && now_s.saturating_sub(used) > limit
        };
        if !matches!(&*self.lock(), State::Valid(b) if b.entries.iter().any(stale)) {
            return Ok(Vec::new());
        }
        self.update(|b| {
            let (gone, kept) = b.entries.drain(..).partition(stale);
            b.entries = kept;
            Ok(gone)
        })
    }

    // For the settings IPC (task 2.9 step 3); tested here already.
    #[allow(dead_code)]
    /// Turns self-join on or off (§3.7). On needs TOTP and nobody
    /// controlling this computer right now (someone at it).
    pub fn set_self_join(&self, on: bool, ctx: OptionContext) -> Result<(), ListError> {
        if on {
            if !ctx.totp_enabled {
                return Err(ListError::TotpRequired);
            }
            if ctx.remote_session_active {
                return Err(ListError::RemoteSessionActive);
            }
        }
        self.update(|b| {
            b.self_join = on;
            Ok(())
        })
    }

    /// TOTP was turned off: self-join goes off with it (§3.7). Returns
    /// whether it was on.
    pub fn on_totp_disabled(&self) -> Result<bool, ListError> {
        if !self.self_join() {
            return Ok(false);
        }
        self.update(|b| {
            b.self_join = false;
            Ok(true)
        })
    }

    // For the settings IPC (task 2.9 step 3); tested here already.
    #[allow(dead_code)]
    pub fn set_allowlist(&self, on: bool) -> Result<(), ListError> {
        self.update(|b| {
            b.allowlist = on;
            Ok(())
        })
    }

    // For the settings IPC (task 2.9 step 3); tested here already.
    #[allow(dead_code)]
    /// Replaces an invalid list with an empty one (the owner's choice).
    pub fn reset(&self) -> Result<(), ListError> {
        let mut state = self.lock();
        let counter = read_counter(&*self.store)
            .map_err(|_| ListError::Io("cannot read the counter".into()))?
            .unwrap_or(0);
        let body = Body {
            format_version: FORMAT_VERSION,
            agent_pk: audit::hex(&self.key.public_key().to_bytes()),
            counter: counter.saturating_add(1),
            allowlist: false,
            self_join: false,
            entries: Vec::new(),
        };
        if let Some(path) = &self.path {
            save(path, &self.key, &*self.store, &body)?;
        }
        *state = State::Valid(body);
        Ok(())
    }
}

fn find(b: &Body, pk: &Pk) -> Option<usize> {
    b.entries.iter().position(|e| e.key().as_ref() == Some(pk))
}

/// Network-supplied names: no control characters, trimmed, bounded;
/// empty ones become `fallback` (the device ID).
pub fn clean_name(name: &str, fallback: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(MAX_NAME_CHARS)
        .collect();
    if cleaned.is_empty() {
        fallback.chars().take(MAX_NAME_CHARS).collect()
    } else {
        cleaned
    }
}

fn read_counter(store: &dyn SecretStore) -> Result<Option<u64>, ()> {
    match store.load(SecretName::ControllerListCounter) {
        Ok(None) => Ok(None),
        Ok(Some(v)) => {
            let raw: [u8; 8] = v.as_slice().try_into().map_err(|_| ())?;
            Ok(Some(u64::from_be_bytes(raw)))
        }
        Err(_) => Err(()),
    }
}

fn load(path: &Path, agent_pk: &PublicKey, store: &dyn SecretStore) -> Result<Body, InvalidReason> {
    let counter = read_counter(store).map_err(|_| InvalidReason::Unreadable)?;
    let bytes = match std::fs::metadata(path) {
        Ok(m) if m.len() > MAX_FILE_BYTES => return Err(InvalidReason::TooLarge),
        Ok(_) => std::fs::read(path).map_err(|_| InvalidReason::Unreadable)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return match counter {
                None | Some(0) => Ok(Body {
                    format_version: FORMAT_VERSION,
                    agent_pk: audit::hex(&agent_pk.to_bytes()),
                    counter: 0,
                    allowlist: false,
                    self_join: false,
                    entries: Vec::new(),
                }),
                Some(_) => Err(InvalidReason::Missing),
            };
        }
        Err(_) => return Err(InvalidReason::Unreadable),
    };
    let file: File = serde_json::from_slice(&bytes).map_err(|_| InvalidReason::Malformed)?;
    let body_bytes = unhex(&file.body).ok_or(InvalidReason::Malformed)?;
    let sig = unhex(&file.sig)
        .and_then(|s| Signature::from_bytes(&s).ok())
        .ok_or(InvalidReason::Malformed)?;
    verify_controller_list(agent_pk, &body_bytes, &sig).map_err(|_| InvalidReason::BadSignature)?;
    let body: Body = serde_json::from_slice(&body_bytes).map_err(|_| InvalidReason::Malformed)?;
    if body.agent_pk != audit::hex(&agent_pk.to_bytes()) {
        return Err(InvalidReason::OtherDevice);
    }
    if body.format_version != FORMAT_VERSION
        || body.entries.len() > MAX_ENTRIES
        || body.entries.iter().any(|e| e.key().is_none())
    {
        return Err(InvalidReason::Malformed);
    }
    let stored = counter.unwrap_or(0);
    if body.counter == stored {
        Ok(body)
    } else if body.counter == stored.saturating_add(1) {
        // Saved, then interrupted before the counter was: finish it.
        if store
            .store(
                SecretName::ControllerListCounter,
                &body.counter.to_be_bytes(),
            )
            .is_err()
        {
            tracing::warn!("cannot update the controller list counter");
        }
        Ok(body)
    } else {
        Err(InvalidReason::RolledBack)
    }
}

/// File first, then the counter (§3.2): an interruption in between leaves
/// a file exactly one ahead, which `load` accepts.
fn save(
    path: &Path,
    key: &IdentityKey,
    store: &dyn SecretStore,
    body: &Body,
) -> Result<(), ListError> {
    let body_bytes = serde_json::to_vec(body).map_err(|e| ListError::Io(e.to_string()))?;
    let sig = sign_controller_list(key, &body_bytes).map_err(|e| ListError::Io(e.to_string()))?;
    let file = File {
        body: audit::hex(&body_bytes),
        sig: audit::hex(&sig.to_bytes()),
    };
    let json = serde_json::to_vec_pretty(&file).map_err(|e| ListError::Io(e.to_string()))?;
    write_atomic(path, &json).map_err(|e| ListError::Io(e.to_string()))?;
    store
        .store(
            SecretName::ControllerListCounter,
            &body.counter.to_be_bytes(),
        )
        .map_err(|e| ListError::Io(e.to_string()))?;
    Ok(())
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| s.get(i..i + 2).and_then(|d| u8::from_str_radix(d, 16).ok()))
        .collect()
}

fn unhex32(s: &str) -> Option<Pk> {
    if s.len() != 2 * PUBLIC_KEY_LEN {
        return None;
    }
    unhex(s)?.try_into().ok()
}

// ---------------------------------------------------------------------------
// Recent controllers (§3.6)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Succeeded,
    Failed,
    NotAllowed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recent {
    pub pk: String,
    /// As the signaling server gave it: display only.
    pub device_id: String,
    pub at_s: u64,
    pub outcome: Outcome,
}

/// The last [`MAX_RECENT`] different controllers that tried to connect.
/// Not signed: only candidates; adding one needs the owner and the
/// current password.
pub struct RecentControllers {
    /// `None`: kept in memory only (tests).
    path: Option<PathBuf>,
    list: Mutex<Vec<Recent>>,
}

impl RecentControllers {
    pub fn open(path: &Path) -> Self {
        let list = std::fs::metadata(path)
            .ok()
            .filter(|m| m.len() <= 64 * 1024)
            .and_then(|_| std::fs::read(path).ok())
            .and_then(|b| serde_json::from_slice::<Vec<Recent>>(&b).ok())
            .map(|mut v| {
                v.retain(|r| unhex32(&r.pk).is_some());
                v.truncate(MAX_RECENT);
                v
            })
            .unwrap_or_default();
        Self {
            path: Some(path.to_owned()),
            list: Mutex::new(list),
        }
    }

    #[cfg(test)]
    pub fn memory() -> Self {
        Self {
            path: None,
            list: Mutex::new(Vec::new()),
        }
    }

    pub fn note(&self, pk: &Pk, device_id: &str, outcome: Outcome, now_s: u64) {
        let device_id = rapport_protocol::device_id::DeviceId::parse(device_id)
            .map_or_else(|_| "?".to_owned(), |d| d.as_str().to_owned());
        let json = {
            let mut list = self.list.lock().unwrap_or_else(PoisonError::into_inner);
            let hex = audit::hex(pk);
            list.retain(|r| r.pk != hex);
            list.insert(
                0,
                Recent {
                    pk: hex,
                    device_id,
                    at_s: now_s,
                    outcome,
                },
            );
            list.truncate(MAX_RECENT);
            serde_json::to_vec_pretty(&*list)
        };
        // A lost entry is harmless: it is a hint for the settings page.
        if let (Some(path), Ok(json)) = (&self.path, json)
            && let Err(e) = write_atomic(path, &json)
        {
            tracing::debug!("cannot save the recent controllers: {e}");
        }
    }

    // For the settings IPC (task 2.9 step 3); tested here already.
    #[allow(dead_code)]
    pub fn list(&self) -> Vec<Recent> {
        self.list
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

#[cfg(test)]
mod tests;
