//! Persistent storage. [`Store`] is the interface; [`SqliteStore`] is the
//! stage-2 implementation (one server, one file). A PostgreSQL
//! implementation can replace it later without touching callers; the SQL here
//! sticks to what both accept.
//!
//! Only metadata is stored: device IDs, public keys, and which devices had an
//! accepted connection recently (`docs/protocol.md` §4.4).

use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension, params};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("could not allocate a device ID")]
    IdExhausted,
    #[error("random number generator failed")]
    Rng,
    #[error("storage task failed")]
    Task,
}

pub type StoreResult<T> = Result<T, StoreError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRecord {
    pub device_id: String,
    pub public_key: [u8; 32],
    pub revoked: bool,
}

/// Storage operations. Implementations are blocking; callers run them on a
/// blocking thread ([`run_blocking`]).
pub trait Store: Send + Sync + 'static {
    /// Registers `public_key`. If it is already registered, returns its
    /// existing ID (registration is idempotent per key). Otherwise allocates
    /// a new ID with `next_id`, retrying up to 8 times on collision.
    fn register(
        &self,
        public_key: &[u8; 32],
        now_s: u64,
        next_id: &mut dyn FnMut() -> Option<String>,
    ) -> StoreResult<String>;

    fn device(&self, device_id: &str) -> StoreResult<Option<DeviceRecord>>;

    /// Records that `a` and `b` had an accepted connection at `now_s`.
    fn record_accept(&self, a: &str, b: &str, now_s: u64) -> StoreResult<()>;

    /// Whether `a` and `b` had an accepted connection at or after `since_s`.
    fn accepted_since(&self, a: &str, b: &str, since_s: u64) -> StoreResult<bool>;

    /// Deletes accept records older than `before_s`.
    fn prune_accepts(&self, before_s: u64) -> StoreResult<()>;
}

/// Runs a blocking storage call off the async runtime.
pub async fn run_blocking<T, F>(store: &Arc<dyn Store>, f: F) -> StoreResult<T>
where
    T: Send + 'static,
    F: FnOnce(&dyn Store) -> StoreResult<T> + Send + 'static,
{
    let store = Arc::clone(store);
    tokio::task::spawn_blocking(move || f(store.as_ref()))
        .await
        .map_err(|_| StoreError::Task)?
}

/// Retries for one registration (`docs/protocol.md` §2.2).
const ID_ATTEMPTS: usize = 8;

pub struct SqliteStore {
    conn: Mutex<Connection>,
}

impl SqliteStore {
    pub fn open(path: &Path) -> StoreResult<Self> {
        Self::init(Connection::open(path)?)
    }

    pub fn in_memory() -> StoreResult<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> StoreResult<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS devices (
                 device_id     TEXT PRIMARY KEY,
                 public_key    BLOB NOT NULL UNIQUE,
                 registered_at BIGINT NOT NULL,
                 revoked       BOOLEAN NOT NULL DEFAULT FALSE
             );
             CREATE TABLE IF NOT EXISTS accepted_pairs (
                 device_a    TEXT NOT NULL,
                 device_b    TEXT NOT NULL,
                 accepted_at BIGINT NOT NULL,
                 PRIMARY KEY (device_a, device_b)
             );",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Stores a pair in a fixed order so (a, b) and (b, a) are one row.
fn ordered<'a>(a: &'a str, b: &'a str) -> (&'a str, &'a str) {
    if a <= b { (a, b) } else { (b, a) }
}

impl Store for SqliteStore {
    fn register(
        &self,
        public_key: &[u8; 32],
        now_s: u64,
        next_id: &mut dyn FnMut() -> Option<String>,
    ) -> StoreResult<String> {
        let conn = self.lock();
        let existing: Option<String> = conn
            .query_row(
                "SELECT device_id FROM devices WHERE public_key = ?1",
                params![public_key.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(id) = existing {
            return Ok(id);
        }
        let now = i64::try_from(now_s).unwrap_or(i64::MAX);
        for _ in 0..ID_ATTEMPTS {
            let id = next_id().ok_or(StoreError::Rng)?;
            let inserted = conn.execute(
                "INSERT INTO devices (device_id, public_key, registered_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT (device_id) DO NOTHING",
                params![id, public_key.as_slice(), now],
            )?;
            if inserted == 1 {
                return Ok(id);
            }
        }
        Err(StoreError::IdExhausted)
    }

    fn device(&self, device_id: &str) -> StoreResult<Option<DeviceRecord>> {
        let conn = self.lock();
        let row: Option<(Vec<u8>, bool)> = conn
            .query_row(
                "SELECT public_key, revoked FROM devices WHERE device_id = ?1",
                params![device_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.and_then(|(pk, revoked)| {
            Some(DeviceRecord {
                device_id: device_id.to_owned(),
                public_key: pk.try_into().ok()?,
                revoked,
            })
        }))
    }

    fn record_accept(&self, a: &str, b: &str, now_s: u64) -> StoreResult<()> {
        let (a, b) = ordered(a, b);
        let now = i64::try_from(now_s).unwrap_or(i64::MAX);
        self.lock().execute(
            "INSERT INTO accepted_pairs (device_a, device_b, accepted_at) VALUES (?1, ?2, ?3)
             ON CONFLICT (device_a, device_b) DO UPDATE SET accepted_at = excluded.accepted_at",
            params![a, b, now],
        )?;
        Ok(())
    }

    fn accepted_since(&self, a: &str, b: &str, since_s: u64) -> StoreResult<bool> {
        let (a, b) = ordered(a, b);
        let since = i64::try_from(since_s).unwrap_or(i64::MAX);
        let found: Option<i64> = self
            .lock()
            .query_row(
                "SELECT 1 FROM accepted_pairs
                 WHERE device_a = ?1 AND device_b = ?2 AND accepted_at >= ?3",
                params![a, b, since],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    fn prune_accepts(&self, before_s: u64) -> StoreResult<()> {
        let before = i64::try_from(before_s).unwrap_or(i64::MAX);
        self.lock().execute(
            "DELETE FROM accepted_pairs WHERE accepted_at < ?1",
            params![before],
        )?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn revoke(store: &SqliteStore, device_id: &str) -> StoreResult<()> {
    store.lock().execute(
        "UPDATE devices SET revoked = TRUE WHERE device_id = ?1",
        params![device_id],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(list: &[&str]) -> impl FnMut() -> Option<String> {
        let mut v: Vec<String> = list.iter().rev().map(|s| (*s).to_owned()).collect();
        move || v.pop()
    }

    #[test]
    fn register_is_idempotent_per_key() -> StoreResult<()> {
        let s = SqliteStore::in_memory()?;
        let id = s.register(&[1; 32], 10, &mut ids(&["11111111116", "22222222224"]))?;
        assert_eq!(id, "11111111116");
        let again = s.register(&[1; 32], 11, &mut ids(&["33333333332"]))?;
        assert_eq!(again, id);
        let rec = s.device(&id)?.expect("stored");
        assert_eq!(rec.public_key, [1; 32]);
        assert!(!rec.revoked);
        assert!(s.device("99999999999")?.is_none());
        Ok(())
    }

    #[test]
    fn register_retries_on_collision_then_gives_up() -> StoreResult<()> {
        let s = SqliteStore::in_memory()?;
        s.register(&[1; 32], 0, &mut ids(&["11111111116"]))?;
        let id = s.register(&[2; 32], 0, &mut ids(&["11111111116", "22222222224"]))?;
        assert_eq!(id, "22222222224");
        let mut same = || Some("11111111116".to_owned());
        assert!(matches!(
            s.register(&[3; 32], 0, &mut same),
            Err(StoreError::IdExhausted)
        ));
        Ok(())
    }

    #[test]
    fn accepted_pairs_are_symmetric_and_expire() -> StoreResult<()> {
        let s = SqliteStore::in_memory()?;
        s.record_accept("b", "a", 100)?;
        assert!(s.accepted_since("a", "b", 50)?);
        assert!(s.accepted_since("b", "a", 100)?);
        assert!(!s.accepted_since("a", "b", 101)?);
        assert!(!s.accepted_since("a", "c", 0)?);
        s.prune_accepts(101)?;
        assert!(!s.accepted_since("a", "b", 0)?);
        Ok(())
    }

    #[test]
    fn revocation_is_visible() -> StoreResult<()> {
        let s = SqliteStore::in_memory()?;
        let id = s.register(&[4; 32], 0, &mut ids(&["44444444440"]))?;
        revoke(&s, &id)?;
        assert!(s.device(&id)?.expect("stored").revoked);
        Ok(())
    }
}
