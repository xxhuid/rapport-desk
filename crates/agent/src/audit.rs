//! The audit log (`docs/stage2-audit-design.md`): JSON lines in the data
//! directory's `audit\`, one file per megabyte, each line chained to the
//! one before by its SHA-256 (format in `rapport_protocol::audit`).
//!
//! * Only this process writes it. Every record is written and synced
//!   before [`AuditLog::record`] returns; a session that cannot be
//!   recorded does not start (design §3.2).
//! * At most [`FAILURES_PER_MINUTE`] failed logins are written per minute;
//!   the rest, and requests a lockout refused, become one summary line
//!   (design §2.3).
//! * Opening checks the whole chain, cuts a half-written last line and
//!   compares the end with `audit-head.toml` beside the directory, which
//!   notices a log cut short while the agent was not running (§4.2, §4.3).
//! * Old files go after [`Retention::keep_days`], or oldest first past
//!   [`Retention::max_mb`]; never the file being written (§3.3).

use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use rapport_protocol::audit::{
    ChainCheck, Event, GENESIS, MAX_LINE_BYTES, PolicySource, PruneReason, Record, Retention,
    SEQ_LIMIT, hash_line,
};
use rapport_protocol::v1::AuditLogPage;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::mpsc;

/// A new file is started once the current one would pass this.
pub const FILE_BYTES: u64 = 1024 * 1024;
/// Failed logins written per minute; the rest are summed up.
pub const FAILURES_PER_MINUTE: u32 = 20;
/// Lines per page at most (`GetAuditLog.limit`).
pub const PAGE_LIMIT: u32 = 100;
/// Bytes of lines per page: one IPC frame (65 792) with room for the
/// message around them.
pub const PAGE_BYTES: usize = 60 * 1024;
/// After a failed open, writes try again this often (review M2).
const RETRY_MS: u64 = 60_000;
const MS_PER_DAY: u64 = 86_400_000;
const MS_PER_MINUTE: u64 = 60_000;
const PREFIX: &str = "audit-";
const SUFFIX: &str = ".jsonl";

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("the audit log is not available")]
    Unavailable,
    #[error("cannot write the audit log: {0}")]
    Io(#[from] std::io::Error),
    #[error("cannot encode an audit record: {0}")]
    Encode(#[from] serde_json::Error),
    #[error("audit record too long")]
    TooLong,
}

/// What `audit-head.toml` keeps: where the log ended, the break already
/// reported, and the retention in force.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Head {
    seq: u64,
    #[serde(default)]
    broken_at: u64,
    /// The first record kept: older files may only go by pruning (review
    /// L3).
    #[serde(default)]
    oldest_seq: u64,
    #[serde(default)]
    keep_days: u32,
    #[serde(default)]
    max_mb: u32,
}

#[derive(Debug, Clone)]
struct FileInfo {
    path: PathBuf,
    /// From the name: the first `seq` in it.
    start_seq: u64,
    bytes: u64,
    first_at_ms: u64,
    last_at_ms: u64,
}

#[derive(Debug, Default)]
struct Throttle {
    minute: u64,
    written: u32,
    /// Not written, for the summary of `minute`.
    pending: u32,
}

struct Inner {
    dir: PathBuf,
    head_path: PathBuf,
    retention: Retention,
    /// [`FILE_BYTES`] (smaller in tests).
    file_bytes: u64,
    /// `retention.max_mb` in bytes (smaller in tests).
    max_bytes: u64,
    files: Vec<FileInfo>,
    /// The last file, open for writing; `None` until the first record or
    /// after a failed write.
    current: Option<File>,
    next_seq: u64,
    last_hash: String,
    broken_at: Option<u64>,
    /// `false`: the log could not be opened; writes fail and try opening
    /// again every [`RETRY_MS`].
    usable: bool,
    retry_at_ms: u64,
    /// The last file could not be read or cut: the next record starts a
    /// new one.
    force_new: bool,
    /// For `agent_started`, also after a late open.
    version: String,
    throttle: Throttle,
}

type Clock = Box<dyn Fn() -> u64 + Send + Sync>;

pub struct AuditLog {
    inner: Mutex<Inner>,
    clock: Clock,
    problems: mpsc::Sender<()>,
    problems_rx: Mutex<Option<mpsc::Receiver<()>>>,
}

fn system_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `audit-0000000001.jsonl` → 1.
fn start_seq(name: &str) -> Option<u64> {
    let digits = name.strip_prefix(PREFIX)?.strip_suffix(SUFFIX)?;
    if digits.len() != 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn file_name(seq: u64) -> String {
    format!("{PREFIX}{seq:010}{SUFFIX}")
}

/// The lines of a file, without newlines; a last line without one too.
fn lines(data: &[u8]) -> impl DoubleEndedIterator<Item = &[u8]> {
    data.split(|b| *b == b'\n').filter(|l| !l.is_empty())
}

impl AuditLog {
    /// Opens (or starts) the log in `dir`; `head` is `audit-head.toml`,
    /// kept outside `dir`. Never fails: without a usable directory every
    /// write fails instead, so sessions are refused (design §3.2).
    pub fn open(dir: &Path, head: &Path, retention: Retention, version: &str) -> Self {
        Self::open_with_clock(dir, head, retention, version, Box::new(system_ms))
    }

    pub fn open_with_clock(
        dir: &Path,
        head: &Path,
        retention: Retention,
        version: &str,
        clock: Clock,
    ) -> Self {
        let (tx, rx) = mpsc::channel(1);
        let retention = retention.clamped();
        let now = clock();
        let mut inner = Inner {
            dir: dir.to_owned(),
            head_path: head.to_owned(),
            retention,
            file_bytes: FILE_BYTES,
            max_bytes: u64::from(retention.max_mb) * 1024 * 1024,
            files: Vec::new(),
            current: None,
            next_seq: 1,
            last_hash: GENESIS.to_owned(),
            broken_at: None,
            usable: false,
            retry_at_ms: 0,
            force_new: false,
            version: version.to_owned(),
            throttle: Throttle::default(),
        };
        inner.open(now);
        Self {
            inner: Mutex::new(inner),
            clock,
            problems: tx,
            problems_rx: Mutex::new(Some(rx)),
        }
    }

    /// Writes one record (failed logins: see [`FAILURES_PER_MINUTE`]).
    pub fn record(&self, event: Event) -> Result<(), AuditError> {
        let now = (self.clock)();
        let mut inner = lock(&self.inner);
        if !inner.usable && now >= inner.retry_at_ms {
            inner.open(now);
        }
        let result = inner.record(event, now);
        drop(inner);
        if let Err(e) = &result {
            tracing::error!("{e}");
            let _ = self.problems.try_send(());
        }
        result
    }

    /// A request a lockout refused before authentication: counted in the
    /// minute's summary only.
    pub fn refused(&self) {
        let now = (self.clock)();
        let mut inner = lock(&self.inner);
        inner.flush_summary(now, false);
        inner.throttle.pending += 1;
    }

    /// The agent stops: the pending summary, `agent_stopped`, the head.
    pub fn stop(&self) {
        let now = (self.clock)();
        let mut inner = lock(&self.inner);
        inner.flush_summary(now, true);
        if let Err(e) = inner.write(Event::AgentStopped {}, now) {
            tracing::error!("{e}");
        }
        inner.save_head();
    }

    /// Lines older than `before_seq` (0: from the newest), newest first.
    pub fn page(&self, before_seq: u64, limit: u32) -> AuditLogPage {
        let limit = limit.clamp(1, PAGE_LIMIT) as usize;
        let before = if before_seq == 0 {
            u64::MAX
        } else {
            before_seq
        };
        let inner = lock(&self.inner);
        let mut page = AuditLogPage {
            oldest_seq: inner.files.first().map_or(0, |f| f.start_seq),
            oldest_at_ms: inner.files.first().map_or(0, |f| f.first_at_ms),
            broken_at_seq: inner.broken_at.unwrap_or(0),
            ..Default::default()
        };
        let mut bytes = 0usize;
        for f in inner.files.iter().rev() {
            if f.start_seq >= before {
                continue;
            }
            let data = match fs::read(&f.path) {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!("cannot read {}: {e}", f.path.display());
                    continue;
                }
            };
            for line in lines(&data).rev() {
                // Never written so long: altered; skipped so the pages
                // after it can still be read (review L4).
                if line.len() > MAX_LINE_BYTES {
                    continue;
                }
                let Ok(r) = Record::parse(line) else {
                    continue;
                };
                if r.seq >= before {
                    continue;
                }
                // Each line costs its length and a few bytes of framing.
                if page.lines.len() == limit || bytes + line.len() + 4 > PAGE_BYTES {
                    page.more = true;
                    return page;
                }
                bytes += line.len() + 4;
                page.lines.push(line.to_vec());
            }
        }
        page
    }

    /// Signals that a record could not be written, once.
    pub fn problems(&self) -> Option<mpsc::Receiver<()>> {
        lock(&self.problems_rx).take()
    }
}

/// What opening found.
struct Start {
    head: Head,
    /// The last run did not end with `agent_stopped`, or left half a line.
    unclean: bool,
}

impl Inner {
    /// Loads the log and writes the opening records; on failure, tries
    /// again after [`RETRY_MS`] (review M2).
    fn open(&mut self, now: u64) {
        self.files.clear();
        self.current = None;
        self.force_new = false;
        self.next_seq = 1;
        self.last_hash = GENESIS.to_owned();
        self.broken_at = None;
        match self.load() {
            Ok(start) => self.begin(start, now),
            Err(e) => {
                self.usable = false;
                self.retry_at_ms = now.saturating_add(RETRY_MS);
                tracing::error!("audit log in {} unavailable: {e}", self.dir.display());
            }
        }
    }

    /// The records written once the log is open.
    fn begin(&mut self, start: Start, now: u64) {
        let mut events = vec![Event::AgentStarted {
            version: self.version.clone(),
            unclean: start.unclean,
        }];
        if let Some(at_seq) = self.broken_at
            && start.head.broken_at != at_seq
        {
            tracing::warn!("audit log: the chain does not hold from record {at_seq}");
            events.push(Event::AuditChainBroken { at_seq });
        }
        let to = self.retention;
        if start.head.keep_days != 0
            && (start.head.keep_days != to.keep_days || start.head.max_mb != to.max_mb)
        {
            events.push(Event::AuditPolicyChanged {
                from: Retention {
                    keep_days: start.head.keep_days,
                    max_mb: start.head.max_mb,
                },
                to,
                source: PolicySource::Config,
            });
        }
        for e in events {
            if let Err(err) = self.write(e, now) {
                tracing::error!("{err}");
            }
        }
        self.prune_and_record(now);
    }

    /// Reads and checks what is there (design §4.3).
    fn load(&mut self) -> Result<Start, AuditError> {
        fs::create_dir_all(&self.dir)?;
        // Missing: a new log. Unreadable or out of range: someone changed
        // it, so the end cannot be checked (review M1).
        let (head, head_bad) = match fs::read_to_string(&self.head_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Head::default(), false),
            Err(_) => (Head::default(), true),
            Ok(t) => match toml::from_str::<Head>(&t) {
                Ok(h) if h.seq <= SEQ_LIMIT && h.oldest_seq <= SEQ_LIMIT => (h, false),
                _ => (Head::default(), true),
            },
        };
        let mut found: Vec<(u64, PathBuf)> = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            if let Some(seq) = entry.file_name().to_str().and_then(start_seq) {
                found.push((seq, entry.path()));
            }
        }
        found.sort();
        let mut chain = ChainCheck::new();
        let mut unclean = false;
        let mut last_event_stopped = true;
        // New records are numbered past any file that could not be read,
        // so no new file takes its name.
        let mut skipped_start = 0;
        let count = found.len();
        for (i, (start, path)) in found.into_iter().enumerate() {
            let last = i + 1 == count;
            // An unreadable file is a break, not a reason to refuse every
            // session (review M2).
            let mut data = match fs::read(&path) {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!("audit log: cannot read {}: {e}", path.display());
                    chain.mark_broken(start);
                    self.force_new |= last;
                    skipped_start = skipped_start.max(start);
                    continue;
                }
            };
            // A record cut off by a crash or power loss: dropped (§4.3).
            if last && !data.is_empty() && data.last() != Some(&b'\n') {
                let keep = data.iter().rposition(|b| *b == b'\n').map_or(0, |p| p + 1);
                let cut = OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .and_then(|f| f.set_len(keep as u64));
                if let Err(e) = cut {
                    // Left as it is; written after, it reads as a break.
                    tracing::warn!("audit log: cannot cut {}: {e}", path.display());
                    self.force_new = true;
                }
                data.truncate(keep);
                unclean = true;
                tracing::warn!("audit log: dropped a half-written last record");
            }
            let mut info = FileInfo {
                path,
                start_seq: start,
                bytes: data.len() as u64,
                first_at_ms: 0,
                last_at_ms: 0,
            };
            for line in lines(&data) {
                chain.feed(line);
                if let Ok(r) = Record::parse(line) {
                    if info.first_at_ms == 0 {
                        info.first_at_ms = r.at_ms;
                    }
                    info.last_at_ms = r.at_ms;
                    last_event_stopped = matches!(r.event, Event::AgentStopped {});
                }
            }
            self.files.push(info);
        }
        let (mut last_seq, last_hash) = match chain.last() {
            Some((s, h)) => (s, h.to_owned()),
            None => (0, GENESIS.to_owned()),
        };
        if head_bad {
            chain.mark_broken(last_seq.saturating_add(1));
        }
        if skipped_start > last_seq {
            last_seq = skipped_start;
        }
        if head.seq > last_seq {
            // Records written before are gone (§4.2). Reported at the
            // first record after the gap, so it stays reported while that
            // record is kept (review L2).
            chain.mark_broken(head.seq.saturating_add(1));
            last_seq = head.seq;
        }
        // Older files went without pruning (review L3).
        if let Some(first) = self.files.first()
            && head.oldest_seq != 0
            && first.start_seq > head.oldest_seq
        {
            chain.mark_broken(first.start_seq);
        }
        self.next_seq = last_seq.min(SEQ_LIMIT).saturating_add(1);
        self.last_hash = last_hash;
        // A break found before stays reported while its records are kept,
        // even if they were rewritten to chain again since.
        let oldest = self.files.first().map_or(self.next_seq, |f| f.start_seq);
        self.broken_at = chain
            .broken_at()
            .or((head.broken_at != 0 && head.broken_at >= oldest).then_some(head.broken_at));
        self.usable = true;
        Ok(Start {
            unclean: unclean || (!self.files.is_empty() && !last_event_stopped),
            head,
        })
    }

    fn save_head(&self) {
        if !self.usable {
            return;
        }
        let head = Head {
            seq: self.next_seq.saturating_sub(1),
            broken_at: self.broken_at.unwrap_or(0),
            oldest_seq: self.files.first().map_or(0, |f| f.start_seq),
            keep_days: self.retention.keep_days,
            max_mb: self.retention.max_mb,
        };
        let result = toml::to_string(&head)
            .map_err(std::io::Error::other)
            .and_then(|t| {
                rapport_keystore::write_atomic(&self.head_path, t.as_bytes())
                    .map_err(std::io::Error::other)
            });
        if let Err(e) = result {
            tracing::warn!("cannot save {}: {e}", self.head_path.display());
        }
    }

    fn record(&mut self, event: Event, now: u64) -> Result<(), AuditError> {
        self.flush_summary(now, false);
        if matches!(event, Event::AuthFailed { .. }) {
            let minute = now / MS_PER_MINUTE;
            if self.throttle.minute != minute {
                self.throttle = Throttle {
                    minute,
                    ..Throttle::default()
                };
            }
            if self.throttle.written >= FAILURES_PER_MINUTE {
                self.throttle.pending += 1;
                return Ok(());
            }
            self.throttle.written += 1;
        }
        let rotated = self.write(event, now)?;
        if rotated {
            self.prune_and_record(now);
        }
        Ok(())
    }

    /// Writes the summary of an earlier minute (`force`: of this one too).
    fn flush_summary(&mut self, now: u64, force: bool) {
        let minute = now / MS_PER_MINUTE;
        if self.throttle.pending == 0 {
            if self.throttle.minute != minute {
                self.throttle = Throttle {
                    minute,
                    ..Throttle::default()
                };
            }
            return;
        }
        if self.throttle.minute == minute && !force {
            return;
        }
        let summary = Event::AuthFailedSummary {
            count: self.throttle.pending,
            from_minute_ms: self.throttle.minute * MS_PER_MINUTE,
        };
        self.throttle = Throttle {
            minute,
            ..Throttle::default()
        };
        if let Err(e) = self.write(summary, now) {
            tracing::error!("{e}");
        }
    }

    /// Appends one record; `true` if a new file was started.
    fn write(&mut self, event: Event, now: u64) -> Result<bool, AuditError> {
        if !self.usable {
            return Err(AuditError::Unavailable);
        }
        let record = Record {
            seq: self.next_seq,
            at_ms: now,
            prev: self.last_hash.clone(),
            event,
        };
        let mut line = record.to_line()?;
        if line.len() > MAX_LINE_BYTES {
            return Err(AuditError::TooLong);
        }
        let hash = hash_line(&line);
        line.push(b'\n');
        let len = line.len() as u64;
        let mut rotated = false;
        let needs_new = self.force_new
            || match self.files.last() {
                None => true,
                Some(f) => f.bytes > 0 && f.bytes + len > self.file_bytes,
            };
        if needs_new {
            let path = self.dir.join(file_name(record.seq));
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?;
            self.current = Some(file);
            self.force_new = false;
            rotated = !self.files.is_empty();
            self.files.push(FileInfo {
                path,
                start_seq: record.seq,
                bytes: 0,
                first_at_ms: now,
                last_at_ms: now,
            });
        }
        let Some(info) = self.files.last_mut() else {
            return Err(AuditError::Unavailable);
        };
        if self.current.is_none() {
            self.current = Some(OpenOptions::new().write(true).open(&info.path)?);
        }
        let Some(file) = self.current.as_mut() else {
            return Err(AuditError::Unavailable);
        };
        let at = info.bytes;
        let written = file
            .seek(SeekFrom::Start(at))
            .and_then(|_| file.write_all(&line))
            .and_then(|()| file.sync_data());
        if let Err(e) = written {
            // Nothing half-written stays behind; reopened next time.
            let _ = file.set_len(at);
            self.current = None;
            return Err(e.into());
        }
        info.bytes += len;
        info.last_at_ms = now;
        if info.first_at_ms == 0 {
            info.first_at_ms = now;
        }
        self.next_seq = self.next_seq.saturating_add(1);
        self.last_hash = hash;
        // Every record moves the end, so a cut-off tail is noticed even
        // after a crash (review M1).
        self.save_head();
        Ok(rotated)
    }

    /// Deletes old files (§3.3) and records what went.
    fn prune_and_record(&mut self, now: u64) {
        for (up_to_seq, why) in self.prune(now) {
            if let Err(e) = self.write(Event::AuditPruned { up_to_seq, why }, now) {
                tracing::error!("{e}");
            }
        }
        self.save_head();
    }

    fn prune(&mut self, now: u64) -> Vec<(u64, PruneReason)> {
        let mut done = Vec::new();
        let keep_ms = u64::from(self.retention.keep_days) * MS_PER_DAY;
        let max_bytes = self.max_bytes;
        let mut removed = None;
        // Oldest first, never the current file. A clock set back keeps
        // everything (`last_at_ms` after `now`).
        while self.files.len() > 1 {
            let f = &self.files[0];
            if !(f.last_at_ms <= now && now - f.last_at_ms > keep_ms) {
                break;
            }
            match self.remove_oldest() {
                Some(up_to) => removed = Some(up_to),
                None => break,
            }
        }
        if let Some(up_to) = removed {
            done.push((up_to, PruneReason::Age));
        }
        let mut removed = None;
        while self.files.len() > 1 && self.files.iter().map(|f| f.bytes).sum::<u64>() > max_bytes {
            match self.remove_oldest() {
                Some(up_to) => removed = Some(up_to),
                None => break,
            }
        }
        if let Some(up_to) = removed {
            done.push((up_to, PruneReason::Size));
        }
        done
    }

    /// Deletes the oldest file; the last `seq` it held.
    fn remove_oldest(&mut self) -> Option<u64> {
        let f = self.files.first()?;
        if let Err(e) = fs::remove_file(&f.path) {
            tracing::warn!("cannot delete {}: {e}", f.path.display());
            return None;
        }
        self.files.remove(0);
        Some(
            self.files
                .first()
                .map_or(0, |n| n.start_seq.saturating_sub(1)),
        )
    }
}

#[cfg(test)]
mod tests;
