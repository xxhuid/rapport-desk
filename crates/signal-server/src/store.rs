//! Persistent storage. [`Store`] is the interface; [`SqliteStore`] is the
//! stage-2 implementation (one server, one file). A PostgreSQL
//! implementation can replace it later without touching callers; the SQL here
//! sticks to what both accept.
//!
//! Only metadata is stored: device IDs, public keys, which devices had an
//! accepted connection recently (`docs/protocol.md` §4.4), and invite codes
//! as SHA-256 hashes with the record of which devices each one registered
//! (ADR 0004 part 1). Invite records are kept for good: nothing here
//! deletes them.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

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
    /// Invite mode and the `Register` carried no invite code.
    #[error("an invite code is required")]
    InviteRequired,
    /// Unknown, malformed, expired, used up or cancelled (not told apart).
    #[error("invite code not valid")]
    InviteInvalid,
    /// An administrator's request that cannot be carried out.
    #[error("{0}")]
    Admin(String),
}

pub type StoreResult<T> = Result<T, StoreError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRecord {
    pub device_id: String,
    pub public_key: [u8; 32],
    pub revoked: bool,
}

/// What a new public key needs to be registered (`docs/protocol.md` §4.2).
#[derive(Clone, PartialEq, Eq)]
pub enum Admission {
    /// `registration = "open"`: anyone.
    Open,
    /// `registration = "invite"`: a valid invite code, unless an
    /// administrator allowed the key (`allow-key`).
    Invite(InviteGiven),
}

/// The invite code a `Register` carried.
#[derive(Clone, PartialEq, Eq)]
pub enum InviteGiven {
    None,
    /// Not a well-formed code: refused like an unknown one.
    Malformed,
    /// SHA-256 of the canonical code; finds an unused code as well as the
    /// code does, so it is wiped too.
    Hash(Zeroizing<[u8; 32]>),
}

impl std::fmt::Debug for Admission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The hash of an unused code finds it as well as the code does.
        f.write_str(match self {
            Self::Open => "Open",
            Self::Invite(InviteGiven::None) => "Invite(None)",
            Self::Invite(InviteGiven::Malformed) => "Invite(Malformed)",
            Self::Invite(InviteGiven::Hash(_)) => "Invite([REDACTED])",
        })
    }
}

/// The outcome of [`Store::register`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Registration {
    /// The key was already registered: its ID; nothing was used up.
    Existing(String),
    /// A new device.
    New { device_id: String, how: Admitted },
}

/// Why a new device was let in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admitted {
    Open,
    AllowedKey,
    /// `hash_prefix`: see [`hash_prefix`].
    Invite {
        hash_prefix: String,
    },
}

impl Registration {
    pub fn device_id(&self) -> &str {
        match self {
            Self::Existing(id) | Self::New { device_id: id, .. } => id,
        }
    }
}

/// Storage operations. Implementations are blocking; callers run them on a
/// blocking thread ([`run_blocking`]).
pub trait Store: Send + Sync + 'static {
    /// Registers `public_key`. If it is already registered, returns its
    /// existing ID (registration is idempotent per key) without looking at
    /// `admission`. Otherwise checks `admission` and allocates a new ID with
    /// `next_id`, retrying up to 8 times on collision. Using up one use of
    /// an invite code and writing the device happen in one transaction:
    /// both or neither, and two devices cannot share the last use.
    fn register(
        &self,
        public_key: &[u8; 32],
        admission: &Admission,
        now_s: u64,
        next_id: &mut dyn FnMut() -> Option<String>,
    ) -> StoreResult<Registration>;

    fn device(&self, device_id: &str) -> StoreResult<Option<DeviceRecord>>;

    /// Records that `a` and `b` had an accepted connection at `now_s`.
    fn record_accept(&self, a: &str, b: &str, now_s: u64) -> StoreResult<()>;

    /// When `a` and `b` last completed an authenticated session, if ever
    /// (and not yet pruned).
    fn last_accept(&self, a: &str, b: &str) -> StoreResult<Option<u64>>;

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

/// First 8 hex digits of an invite code's hash: how logs and the admin
/// commands name an invite without revealing it (ADR 0004).
pub fn hash_prefix(hash: &[u8]) -> String {
    hash.iter().take(4).map(|b| format!("{b:02x}")).collect()
}

/// A new invite code, as the admin command creates it.
#[derive(Clone)]
pub struct NewInvite {
    /// SHA-256 of the canonical code.
    pub hash: [u8; 32],
    pub uses: u32,
    pub expires_at_s: u64,
    pub note: String,
}

/// One invite code and what it registered (admin listing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteRecord {
    pub hash_prefix: String,
    /// `None`: an administrator. Otherwise an `inviters` row (stage 4).
    pub created_by: Option<i64>,
    pub created_at_s: u64,
    pub expires_at_s: u64,
    pub uses_total: u32,
    pub uses_left: u32,
    pub note: String,
    pub cancelled_at_s: Option<u64>,
    /// Devices it registered, with the time, oldest first.
    pub used_by: Vec<(String, u64)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InviteStatus {
    Usable,
    UsedUp,
    Expired,
    Cancelled,
}

impl InviteRecord {
    pub fn status(&self, now_s: u64) -> InviteStatus {
        if self.cancelled_at_s.is_some() {
            InviteStatus::Cancelled
        } else if self.uses_left == 0 {
            InviteStatus::UsedUp
        } else if self.expires_at_s <= now_s {
            InviteStatus::Expired
        } else {
            InviteStatus::Usable
        }
    }
}

/// A key an administrator let register without an invite code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedKey {
    pub public_key: [u8; 32],
    pub device_id: Option<String>,
    pub note: String,
    pub added_at_s: u64,
}

/// One administrator action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminEvent {
    pub at_s: u64,
    /// The operating-system user who ran the command.
    pub actor: String,
    pub action: String,
    pub detail: String,
}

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
        // The admin commands open the same file while the server runs.
        conn.busy_timeout(Duration::from_secs(5))?;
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
             );
             -- ADR 0004: who may create invite codes, with quotas. Used
             -- from stage 4; created now so invite records need no migration.
             CREATE TABLE IF NOT EXISTS inviters (
                 id                INTEGER PRIMARY KEY,
                 controller_pk     BLOB NOT NULL UNIQUE,
                 note              TEXT NOT NULL DEFAULT '',
                 monthly_quota     INTEGER NOT NULL DEFAULT 5,
                 max_uses_per_code INTEGER NOT NULL DEFAULT 1,
                 max_ttl_s         BIGINT NOT NULL DEFAULT 604800,
                 expires_at_s      BIGINT,
                 granted_at_s      BIGINT NOT NULL,
                 revoked_at_s      BIGINT
             );
             CREATE TABLE IF NOT EXISTS invites (
                 id             INTEGER PRIMARY KEY,
                 code_prefix    BLOB NOT NULL,
                 code_hash      BLOB NOT NULL UNIQUE,
                 created_by     INTEGER REFERENCES inviters (id),
                 created_at_s   BIGINT NOT NULL,
                 expires_at_s   BIGINT NOT NULL,
                 uses_total     INTEGER NOT NULL,
                 uses_left      INTEGER NOT NULL,
                 note           TEXT NOT NULL DEFAULT '',
                 cancelled_at_s BIGINT
             );
             CREATE INDEX IF NOT EXISTS invites_by_prefix ON invites (code_prefix);
             CREATE TABLE IF NOT EXISTS invite_uses (
                 invite_id INTEGER NOT NULL REFERENCES invites (id),
                 device_id TEXT NOT NULL,
                 used_at_s BIGINT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS invite_uses_by_invite ON invite_uses (invite_id);
             -- What administrators did (ADR 0004 audit); kept for good.
             CREATE TABLE IF NOT EXISTS admin_events (
                 at_s   BIGINT NOT NULL,
                 actor  TEXT NOT NULL,
                 action TEXT NOT NULL,
                 detail TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS allowed_keys (
                 public_key BLOB PRIMARY KEY,
                 device_id  TEXT,
                 note       TEXT NOT NULL DEFAULT '',
                 added_at_s BIGINT NOT NULL
             );",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Stores a new invite code (admin command), with its audit record in
    /// the same transaction: the caller shows the code only after this
    /// returns, so no usable code exists without its record.
    pub fn create_invite(&self, invite: &NewInvite, actor: &str, now_s: u64) -> StoreResult<()> {
        if invite.uses == 0 {
            return Err(StoreError::Admin("an invite needs at least one use".into()));
        }
        if invite.expires_at_s <= now_s {
            return Err(StoreError::Admin("the expiry is in the past".into()));
        }
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO invites (code_prefix, code_hash, created_by, created_at_s,
                                  expires_at_s, uses_total, uses_left, note)
             VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?5, ?6)",
            params![
                &invite.hash[..8],
                invite.hash.as_slice(),
                to_i64(now_s),
                to_i64(invite.expires_at_s),
                invite.uses,
                invite.note
            ],
        )?;
        audit(
            &tx,
            actor,
            "invite create",
            &format!(
                "invite {}, uses {}, expires {}",
                hash_prefix(&invite.hash),
                invite.uses,
                format_utc(invite.expires_at_s)
            ),
            now_s,
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Every invite code, newest first, with the devices it registered.
    pub fn invites(&self) -> StoreResult<Vec<InviteRecord>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, code_hash, created_by, created_at_s, expires_at_s,
                    uses_total, uses_left, note, cancelled_at_s
             FROM invites ORDER BY created_at_s DESC, id DESC",
        )?;
        let mut uses_stmt = conn.prepare(
            "SELECT device_id, used_at_s FROM invite_uses
             WHERE invite_id = ?1 ORDER BY used_at_s, rowid",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    InviteRecord {
                        hash_prefix: String::new(),
                        created_by: r.get(2)?,
                        created_at_s: to_u64(r.get(3)?),
                        expires_at_s: to_u64(r.get(4)?),
                        uses_total: r.get(5)?,
                        uses_left: r.get(6)?,
                        note: r.get(7)?,
                        cancelled_at_s: r.get::<_, Option<i64>>(8)?.map(to_u64),
                        used_by: Vec::new(),
                    },
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut out = Vec::with_capacity(rows.len());
        for (id, hash, mut rec) in rows {
            rec.hash_prefix = hash_prefix(&hash);
            rec.used_by = uses_stmt
                .query_map(params![id], |r| Ok((r.get(0)?, to_u64(r.get(1)?))))?
                .collect::<Result<_, _>>()?;
            out.push(rec);
        }
        Ok(out)
    }

    /// Cancels the still-usable invite whose hash starts with `prefix` (hex,
    /// at least 8 digits). Devices it registered are not affected.
    pub fn cancel_invite(&self, prefix: &str, actor: &str, now_s: u64) -> StoreResult<String> {
        let prefix = prefix.to_ascii_lowercase();
        if prefix.len() < 8 || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(StoreError::Admin(
                "give at least the first 8 hex digits shown by `invite list`".into(),
            ));
        }
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let matches: Vec<(i64, String, i64, i64, Option<i64>)> = {
            let mut stmt = tx.prepare(
                "SELECT id, code_hash, uses_left, expires_at_s, cancelled_at_s FROM invites",
            )?;
            stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    full_hex(&r.get::<_, Vec<u8>>(1)?),
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                ))
            })?
            .filter(|row| !matches!(row, Ok((_, h, ..)) if !h.starts_with(&prefix)))
            .collect::<Result<_, _>>()?
        };
        let (id, hash, uses_left, expires_at_s, cancelled) = match matches.as_slice() {
            [] => return Err(StoreError::Admin("no invite matches".into())),
            [one] => one.clone(),
            _ => {
                return Err(StoreError::Admin(
                    "several invites match; give more digits".into(),
                ));
            }
        };
        if cancelled.is_some() || uses_left == 0 || expires_at_s <= to_i64(now_s) {
            return Err(StoreError::Admin(
                "that invite can no longer be used anyway".into(),
            ));
        }
        tx.execute(
            "UPDATE invites SET cancelled_at_s = ?2 WHERE id = ?1",
            params![id, to_i64(now_s)],
        )?;
        let short = hash[..8].to_owned();
        audit(
            &tx,
            actor,
            "invite cancel",
            &format!("invite {short}"),
            now_s,
        )?;
        tx.commit()?;
        Ok(short)
    }

    /// Lets `public_key` register once without an invite code, getting
    /// `device_id` back if that ID is still free (ADR 0004, lost database).
    pub fn allow_key(
        &self,
        public_key: &[u8; 32],
        device_id: Option<&str>,
        note: &str,
        actor: &str,
        now_s: u64,
    ) -> StoreResult<()> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let registered: Option<String> = tx
            .query_row(
                "SELECT device_id FROM devices WHERE public_key = ?1",
                params![public_key.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(id) = registered {
            return Err(StoreError::Admin(format!(
                "this key is already registered as {id}; it can log in"
            )));
        }
        tx.execute(
            "INSERT INTO allowed_keys (public_key, device_id, note, added_at_s)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (public_key) DO UPDATE
             SET device_id = excluded.device_id, note = excluded.note,
                 added_at_s = excluded.added_at_s",
            params![public_key.as_slice(), device_id, note, to_i64(now_s)],
        )?;
        audit(
            &tx,
            actor,
            "allow-key",
            &format!(
                "key {}, device ID {}",
                full_hex(public_key),
                device_id.unwrap_or("-")
            ),
            now_s,
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn allowed_keys(&self) -> StoreResult<Vec<AllowedKey>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT public_key, device_id, note, added_at_s FROM allowed_keys
             ORDER BY added_at_s",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    to_u64(r.get(3)?),
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows
            .into_iter()
            .filter_map(|(pk, device_id, note, added_at_s)| {
                Some(AllowedKey {
                    public_key: pk.try_into().ok()?,
                    device_id,
                    note,
                    added_at_s,
                })
            })
            .collect())
    }

    /// Administrators' actions, oldest first.
    pub fn admin_events(&self) -> StoreResult<Vec<AdminEvent>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT at_s, actor, action, detail FROM admin_events ORDER BY at_s, rowid")?;
        let rows = stmt
            .query_map([], |r| {
                Ok(AdminEvent {
                    at_s: to_u64(r.get(0)?),
                    actor: r.get(1)?,
                    action: r.get(2)?,
                    detail: r.get(3)?,
                })
            })?
            .collect::<Result<_, _>>()?;
        Ok(rows)
    }

    /// Withdraws an `allow-key`. `false` if the key was not listed.
    pub fn disallow_key(
        &self,
        public_key: &[u8; 32],
        actor: &str,
        now_s: u64,
    ) -> StoreResult<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute(
            "DELETE FROM allowed_keys WHERE public_key = ?1",
            params![public_key.as_slice()],
        )?;
        if n == 1 {
            let detail = format!("key {}", full_hex(public_key));
            audit(&tx, actor, "allow-key remove", &detail, now_s)?;
        }
        tx.commit()?;
        Ok(n == 1)
    }
}

/// Records an administrator's action inside `tx` (`detail` holds no
/// secret: invites are named by their hash prefix).
fn audit(
    tx: &Transaction<'_>,
    actor: &str,
    action: &str,
    detail: &str,
    now_s: u64,
) -> StoreResult<()> {
    tx.execute(
        "INSERT INTO admin_events (at_s, actor, action, detail) VALUES (?1, ?2, ?3, ?4)",
        params![to_i64(now_s), actor, action, detail],
    )?;
    Ok(())
}

/// `YYYY-MM-DD HH:MM` in UTC (admin output and audit records).
pub fn format_utc(t_s: u64) -> String {
    let days = i64::try_from(t_s / 86_400).unwrap_or(i64::MAX);
    let secs = t_s % 86_400;
    // Howard Hinnant's days-to-civil algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        secs / 3600,
        secs % 3600 / 60
    )
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn to_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

fn full_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Inserts a device under the first free ID `next_id` yields.
fn insert_device(
    tx: &Transaction<'_>,
    public_key: &[u8; 32],
    now: i64,
    next_id: &mut dyn FnMut() -> Option<String>,
) -> StoreResult<String> {
    for _ in 0..ID_ATTEMPTS {
        let id = next_id().ok_or(StoreError::Rng)?;
        let inserted = tx.execute(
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

/// The invite whose hash is `hash`, if it can still be used. The lookup
/// uses the first 8 bytes; the full hash is compared in constant time
/// (`docs/protocol.md` §4.2).
fn find_usable_invite(tx: &Transaction<'_>, hash: &[u8; 32], now: i64) -> StoreResult<Option<i64>> {
    let mut stmt = tx.prepare(
        "SELECT id, code_hash, uses_left, expires_at_s, cancelled_at_s
         FROM invites WHERE code_prefix = ?1",
    )?;
    let rows = stmt.query_map(params![&hash[..8]], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, Option<i64>>(4)?,
        ))
    })?;
    let mut found = None;
    for row in rows {
        let (id, stored, uses_left, expires_at_s, cancelled) = row?;
        if bool::from(stored.as_slice().ct_eq(hash.as_slice()))
            && uses_left > 0
            && expires_at_s > now
            && cancelled.is_none()
        {
            found = Some(id);
        }
    }
    Ok(found)
}

/// Stores a pair in a fixed order so (a, b) and (b, a) are one row.
fn ordered<'a>(a: &'a str, b: &'a str) -> (&'a str, &'a str) {
    if a <= b { (a, b) } else { (b, a) }
}

impl Store for SqliteStore {
    fn register(
        &self,
        public_key: &[u8; 32],
        admission: &Admission,
        now_s: u64,
        next_id: &mut dyn FnMut() -> Option<String>,
    ) -> StoreResult<Registration> {
        let mut conn = self.lock();
        // IMMEDIATE: take the write lock now, so an admin command writing
        // between our read and our write cannot fail this with SQLITE_BUSY.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT device_id FROM devices WHERE public_key = ?1",
                params![public_key.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(id) = existing {
            return Ok(Registration::Existing(id));
        }
        let now = to_i64(now_s);
        let allowed: Option<Option<String>> = tx
            .query_row(
                "SELECT device_id FROM allowed_keys WHERE public_key = ?1",
                params![public_key.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        let (device_id, how) = if let Some(mut wanted) = allowed {
            // One use: once registered, the key logs in like any other.
            tx.execute(
                "DELETE FROM allowed_keys WHERE public_key = ?1",
                params![public_key.as_slice()],
            )?;
            let mut ids = || wanted.take().or_else(&mut *next_id);
            let id = insert_device(&tx, public_key, now, &mut ids)?;
            (id, Admitted::AllowedKey)
        } else {
            match admission {
                Admission::Open => (
                    insert_device(&tx, public_key, now, next_id)?,
                    Admitted::Open,
                ),
                Admission::Invite(InviteGiven::None) => return Err(StoreError::InviteRequired),
                Admission::Invite(InviteGiven::Malformed) => {
                    return Err(StoreError::InviteInvalid);
                }
                Admission::Invite(InviteGiven::Hash(hash)) => {
                    let invite =
                        find_usable_invite(&tx, hash, now)?.ok_or(StoreError::InviteInvalid)?;
                    let taken = tx.execute(
                        "UPDATE invites SET uses_left = uses_left - 1
                         WHERE id = ?1 AND uses_left > 0 AND expires_at_s > ?2
                           AND cancelled_at_s IS NULL",
                        params![invite, now],
                    )?;
                    if taken != 1 {
                        return Err(StoreError::InviteInvalid);
                    }
                    let id = insert_device(&tx, public_key, now, next_id)?;
                    tx.execute(
                        "INSERT INTO invite_uses (invite_id, device_id, used_at_s)
                         VALUES (?1, ?2, ?3)",
                        params![invite, id, now],
                    )?;
                    (
                        id,
                        Admitted::Invite {
                            hash_prefix: hash_prefix(hash.as_slice()),
                        },
                    )
                }
            }
        };
        tx.commit()?;
        Ok(Registration::New { device_id, how })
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
        self.lock().execute(
            "INSERT INTO accepted_pairs (device_a, device_b, accepted_at) VALUES (?1, ?2, ?3)
             ON CONFLICT (device_a, device_b) DO UPDATE SET accepted_at = excluded.accepted_at",
            params![a, b, to_i64(now_s)],
        )?;
        Ok(())
    }

    fn last_accept(&self, a: &str, b: &str) -> StoreResult<Option<u64>> {
        let (a, b) = ordered(a, b);
        let found: Option<i64> = self
            .lock()
            .query_row(
                "SELECT accepted_at FROM accepted_pairs WHERE device_a = ?1 AND device_b = ?2",
                params![a, b],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.map(to_u64))
    }

    fn prune_accepts(&self, before_s: u64) -> StoreResult<()> {
        self.lock().execute(
            "DELETE FROM accepted_pairs WHERE accepted_at < ?1",
            params![to_i64(before_s)],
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

    fn new_id(r: StoreResult<Registration>) -> StoreResult<String> {
        match r? {
            Registration::New { device_id, .. } => Ok(device_id),
            other => panic!("expected a new device, got {other:?}"),
        }
    }

    const OPEN: Admission = Admission::Open;

    fn with(hash: [u8; 32]) -> Admission {
        Admission::Invite(InviteGiven::Hash(Zeroizing::new(hash)))
    }

    fn invite(s: &SqliteStore, hash: [u8; 32], uses: u32, expires_at_s: u64) -> StoreResult<()> {
        s.create_invite(
            &NewInvite {
                hash,
                uses,
                expires_at_s,
                note: "test".into(),
            },
            "test",
            0,
        )
    }

    #[test]
    fn register_is_idempotent_per_key() -> StoreResult<()> {
        let s = SqliteStore::in_memory()?;
        let id = new_id(s.register(&[1; 32], &OPEN, 10, &mut ids(&["11111111116"])))?;
        assert_eq!(id, "11111111116");
        // Already registered: no invite needed, none used.
        let none = Admission::Invite(InviteGiven::None);
        let again = s.register(&[1; 32], &none, 11, &mut ids(&["33333333332"]))?;
        assert_eq!(again, Registration::Existing(id.clone()));
        let rec = s.device(&id)?.expect("stored");
        assert_eq!(rec.public_key, [1; 32]);
        assert!(!rec.revoked);
        assert!(s.device("99999999999")?.is_none());
        Ok(())
    }

    #[test]
    fn register_retries_on_collision_then_gives_up() -> StoreResult<()> {
        let s = SqliteStore::in_memory()?;
        s.register(&[1; 32], &OPEN, 0, &mut ids(&["11111111116"]))?;
        let id = new_id(s.register(
            &[2; 32],
            &OPEN,
            0,
            &mut ids(&["11111111116", "22222222224"]),
        ))?;
        assert_eq!(id, "22222222224");
        let mut same = || Some("11111111116".to_owned());
        assert!(matches!(
            s.register(&[3; 32], &OPEN, 0, &mut same),
            Err(StoreError::IdExhausted)
        ));
        Ok(())
    }

    #[test]
    fn invite_mode_needs_a_valid_code() -> StoreResult<()> {
        let s = SqliteStore::in_memory()?;
        invite(&s, [7; 32], 1, 100)?;
        let mut next = ids(&["11111111116", "22222222224"]);
        assert!(matches!(
            s.register(
                &[1; 32],
                &Admission::Invite(InviteGiven::None),
                1,
                &mut next
            ),
            Err(StoreError::InviteRequired)
        ));
        assert!(matches!(
            s.register(
                &[1; 32],
                &Admission::Invite(InviteGiven::Malformed),
                1,
                &mut next
            ),
            Err(StoreError::InviteInvalid)
        ));
        // Same 8-byte prefix, different hash: the full hash must match.
        let mut near = [7; 32];
        near[31] = 8;
        assert!(matches!(
            s.register(&[1; 32], &with(near), 1, &mut next),
            Err(StoreError::InviteInvalid)
        ));
        let r = s.register(&[1; 32], &with([7; 32]), 5, &mut next)?;
        assert_eq!(
            r,
            Registration::New {
                device_id: "11111111116".into(),
                how: Admitted::Invite {
                    hash_prefix: "07070707".into()
                },
            }
        );
        // One use only.
        assert!(matches!(
            s.register(&[2; 32], &with([7; 32]), 6, &mut next),
            Err(StoreError::InviteInvalid)
        ));
        let list = s.invites()?;
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].uses_left, 0);
        assert_eq!(list[0].status(6), InviteStatus::UsedUp);
        assert_eq!(list[0].used_by, vec![("11111111116".to_owned(), 5)]);
        Ok(())
    }

    #[test]
    fn expired_and_cancelled_invites_are_refused() -> StoreResult<()> {
        let s = SqliteStore::in_memory()?;
        invite(&s, [1; 32], 3, 100)?;
        invite(&s, [2; 32], 3, 100)?;
        let mut next = ids(&["11111111116", "22222222224", "33333333332"]);
        assert!(matches!(
            s.register(&[9; 32], &with([1; 32]), 100, &mut next),
            Err(StoreError::InviteInvalid)
        ));
        new_id(s.register(&[9; 32], &with([2; 32]), 10, &mut next))?;
        assert_eq!(s.cancel_invite("02020202", "test", 11)?, "02020202");
        assert!(matches!(
            s.register(&[8; 32], &with([2; 32]), 12, &mut next),
            Err(StoreError::InviteInvalid)
        ));
        // Cancelling did not touch the device it registered.
        assert!(s.device("11111111116")?.is_some());
        let rec = s
            .invites()?
            .into_iter()
            .find(|r| r.hash_prefix == "02020202")
            .expect("listed");
        assert_eq!(rec.status(12), InviteStatus::Cancelled);
        assert_eq!(rec.uses_left, 2);
        assert_eq!(rec.used_by.len(), 1);
        Ok(())
    }

    #[test]
    fn a_failed_allocation_uses_nothing() -> StoreResult<()> {
        let s = SqliteStore::in_memory()?;
        s.register(&[1; 32], &OPEN, 0, &mut ids(&["11111111116"]))?;
        invite(&s, [5; 32], 1, 100)?;
        let mut same = || Some("11111111116".to_owned());
        assert!(matches!(
            s.register(&[2; 32], &with([5; 32]), 1, &mut same),
            Err(StoreError::IdExhausted)
        ));
        assert_eq!(s.invites()?[0].uses_left, 1);
        assert!(s.invites()?[0].used_by.is_empty());
        new_id(s.register(&[2; 32], &with([5; 32]), 2, &mut ids(&["22222222224"])))?;
        Ok(())
    }

    #[test]
    fn concurrent_registrations_share_no_use() -> StoreResult<()> {
        let s = Arc::new(SqliteStore::in_memory()?);
        invite(&s, [6; 32], 1, 100)?;
        let handles: Vec<_> = (0u8..8)
            .map(|i| {
                let s = Arc::clone(&s);
                std::thread::spawn(move || {
                    let id = format!("1111111111{i}");
                    let mut next = move || Some(id.clone());
                    s.register(&[10 + i; 32], &with([6; 32]), 1, &mut next)
                })
            })
            .collect();
        let ok = handles
            .into_iter()
            .map(|h| h.join().expect("thread"))
            .filter(|r| r.is_ok())
            .count();
        assert_eq!(ok, 1);
        Ok(())
    }

    #[test]
    fn allowed_keys_skip_the_invite_once_and_get_their_id_back() -> StoreResult<()> {
        let s = SqliteStore::in_memory()?;
        s.allow_key(&[3; 32], Some("33333333332"), "office", "test", 0)?;
        assert_eq!(s.allowed_keys()?.len(), 1);
        let none = Admission::Invite(InviteGiven::None);
        let r = s.register(&[3; 32], &none, 1, &mut ids(&["11111111116"]))?;
        assert_eq!(
            r,
            Registration::New {
                device_id: "33333333332".into(),
                how: Admitted::AllowedKey
            }
        );
        assert!(s.allowed_keys()?.is_empty());
        // Already registered: nothing to allow.
        assert!(matches!(
            s.allow_key(&[3; 32], None, "", "test", 2),
            Err(StoreError::Admin(_))
        ));
        // The wanted ID is taken: a new one.
        s.allow_key(&[4; 32], Some("33333333332"), "", "test", 2)?;
        let id = new_id(s.register(&[4; 32], &none, 3, &mut ids(&["44444444440"])))?;
        assert_eq!(id, "44444444440");
        // Withdrawn before use.
        s.allow_key(&[5; 32], None, "", "test", 4)?;
        assert!(s.disallow_key(&[5; 32], "test", 9)?);
        assert!(!s.disallow_key(&[5; 32], "test", 9)?);
        assert!(matches!(
            s.register(&[5; 32], &none, 5, &mut ids(&["55555555558"])),
            Err(StoreError::InviteRequired)
        ));
        Ok(())
    }

    #[test]
    fn admin_changes_and_their_audit_records_commit_together() -> StoreResult<()> {
        let s = SqliteStore::in_memory()?;
        invite(&s, [9; 32], 1, 100)?;
        // The same code again fails on the unique hash: no record either.
        assert!(invite(&s, [9; 32], 1, 100).is_err());
        assert!(s.cancel_invite("ffffffff", "test", 1).is_err());
        s.allow_key(&[1; 32], None, "", "test", 2)?;
        assert!(!s.disallow_key(&[2; 32], "test", 3)?);
        let events = s.admin_events()?;
        let actions: Vec<&str> = events.iter().map(|e| e.action.as_str()).collect();
        assert_eq!(actions, ["invite create", "allow-key"]);
        assert!(
            events[0]
                .detail
                .starts_with("invite 09090909, uses 1, expires 1970-01-01")
        );
        assert!(events.iter().all(|e| e.actor == "test"));
        Ok(())
    }

    #[test]
    fn cancel_needs_one_usable_match() -> StoreResult<()> {
        let s = SqliteStore::in_memory()?;
        invite(&s, [0xab; 32], 1, 100)?;
        let mut other = [0xab; 32];
        other[5] = 0;
        invite(&s, other, 1, 100)?;
        assert!(matches!(
            s.cancel_invite("abab", "test", 1),
            Err(StoreError::Admin(_))
        ));
        assert!(matches!(
            s.cancel_invite("abababab", "test", 1),
            Err(StoreError::Admin(_))
        ));
        assert!(matches!(
            s.cancel_invite("cdcdcdcd", "test", 1),
            Err(StoreError::Admin(_))
        ));
        assert_eq!(s.cancel_invite("ABABABABABAB", "test", 1)?, "abababab");
        assert!(matches!(
            s.cancel_invite("ababababababab", "test", 1),
            Err(StoreError::Admin(_))
        ));
        // Expired ones cannot be cancelled either.
        assert!(matches!(
            s.cancel_invite("ababababab00", "test", 200),
            Err(StoreError::Admin(_))
        ));
        Ok(())
    }

    #[test]
    fn accepted_pairs_are_symmetric_and_expire() -> StoreResult<()> {
        let s = SqliteStore::in_memory()?;
        s.record_accept("b", "a", 100)?;
        assert_eq!(s.last_accept("a", "b")?, Some(100));
        assert_eq!(s.last_accept("b", "a")?, Some(100));
        assert_eq!(s.last_accept("a", "c")?, None);
        s.prune_accepts(101)?;
        assert_eq!(s.last_accept("a", "b")?, None);
        Ok(())
    }

    #[test]
    fn revocation_is_visible() -> StoreResult<()> {
        let s = SqliteStore::in_memory()?;
        let id = new_id(s.register(&[4; 32], &OPEN, 0, &mut ids(&["44444444440"])))?;
        revoke(&s, &id)?;
        assert!(s.device(&id)?.expect("stored").revoked);
        Ok(())
    }
}
