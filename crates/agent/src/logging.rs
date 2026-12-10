//! Run log files (`docs/stage2-agent-design.md` §8.3): one file per day,
//! `logs\agent-YYYY-MM-DD.log` (UTC date) in the data directory, kept 14
//! days and never more than 50 MB in total.
//!
//! The budget: earlier days together keep at most [`MAX_TOTAL`] −
//! [`MAX_DAY`] (oldest deleted first), and today's file stops growing at
//! [`MAX_DAY`] after one closing line. Only metadata is logged (AGENTS.md
//! §6 rule 6); this module does not change what is logged, only where.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_TOTAL: u64 = 50 * 1024 * 1024;
pub const MAX_DAY: u64 = 10 * 1024 * 1024;
pub const KEEP_DAYS: usize = 14;
const PREFIX: &str = "agent-";
const SUFFIX: &str = ".log";

struct Current {
    day: i64,
    file: File,
    written: u64,
    full: bool,
}

#[derive(Default)]
struct Inner {
    dir: Option<PathBuf>,
    current: Option<Current>,
}

/// Shared by the log layer; the directory is set once it is known (logging
/// starts before the arguments are read).
#[derive(Clone, Default)]
pub struct LogFiles {
    inner: Arc<Mutex<Inner>>,
}

impl LogFiles {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts writing to `dir` (created if needed) and prunes old files.
    pub fn set_dir(&self, dir: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(dir)?;
        let mut inner = self.lock();
        inner.dir = Some(dir.to_owned());
        inner.current = None;
        Ok(())
    }

    fn write_line(&self, buf: &[u8], now_s: u64) -> std::io::Result<()> {
        let mut inner = self.lock();
        let Some(dir) = inner.dir.clone() else {
            return Ok(());
        };
        let day = day_number(now_s);
        if inner.current.as_ref().is_none_or(|c| c.day != day) {
            inner.current = None;
            prune(&dir, &file_name(day));
            let path = dir.join(file_name(day));
            let file = OpenOptions::new().create(true).append(true).open(&path)?;
            let written = file.metadata().map(|m| m.len()).unwrap_or(0);
            inner.current = Some(Current {
                day,
                file,
                written,
                full: written >= MAX_DAY,
            });
        }
        let Some(cur) = inner.current.as_mut() else {
            return Ok(());
        };
        if cur.full {
            return Ok(());
        }
        let len = buf.len() as u64;
        if cur.written + len > MAX_DAY {
            cur.full = true;
            let note = b"log size limit for today reached; further lines are dropped\n";
            cur.file.write_all(note)?;
            cur.written += note.len() as u64;
            return Ok(());
        }
        cur.file.write_all(buf)?;
        cur.written += len;
        Ok(())
    }
}

/// The writer handed to `tracing_subscriber::fmt` (one per event).
pub struct LogWriter(LogFiles);

impl Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        // A full disk must not take the agent down: errors are swallowed.
        let _ = self.0.write_line(buf, now);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogFiles {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter(self.clone())
    }
}

fn file_name(day: i64) -> String {
    let (y, m, d) = civil_from_days(day);
    format!("{PREFIX}{y:04}-{m:02}-{d:02}{SUFFIX}")
}

fn day_number(unix_s: u64) -> i64 {
    i64::try_from(unix_s / 86_400).unwrap_or(0)
}

/// Days since 1970-01-01 → (year, month, day), proleptic Gregorian
/// (H. Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// Deletes old log files: more than [`KEEP_DAYS`] − 1 earlier days, then
/// the oldest until earlier days fit in [`MAX_TOTAL`] − [`MAX_DAY`].
/// `today` is never touched. Names sort by date.
fn prune(dir: &Path, today: &str) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut old: Vec<(String, u64)> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let ours = name.starts_with(PREFIX) && name.ends_with(SUFFIX) && name != today;
            ours.then(|| (name, e.metadata().map(|m| m.len()).unwrap_or(0)))
        })
        .collect();
    old.sort();
    let mut total: u64 = old.iter().map(|(_, len)| len).sum();
    let mut count = old.len();
    for (name, len) in &old {
        if count < KEEP_DAYS && total <= MAX_TOTAL - MAX_DAY {
            break;
        }
        if std::fs::remove_file(dir.join(name)).is_ok() {
            count -= 1;
            total -= len;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;

    #[test]
    fn dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(file_name(day_number(1_798_675_200)), "agent-2026-12-31.log");
        assert_eq!(civil_from_days(day_number(951_782_400)), (2000, 2, 29));
    }

    #[test]
    fn writes_one_file_per_day() {
        let tmp = tempfile::tempdir().unwrap();
        let logs = LogFiles::default();
        // Before the directory is known, lines go nowhere.
        logs.write_line(b"early\n", 0).unwrap();
        logs.set_dir(tmp.path()).unwrap();
        logs.write_line(b"a\n", 0).unwrap();
        logs.write_line(b"b\n", 10).unwrap();
        logs.write_line(b"c\n", DAY).unwrap();
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("agent-1970-01-01.log")).unwrap(),
            "a\nb\n"
        );
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("agent-1970-01-02.log")).unwrap(),
            "c\n"
        );
    }

    #[test]
    fn a_day_stops_at_its_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let logs = LogFiles::default();
        logs.set_dir(tmp.path()).unwrap();
        let line = vec![b'x'; 1024 * 1024];
        for _ in 0..12 {
            logs.write_line(&line, 0).unwrap();
        }
        let len = std::fs::metadata(tmp.path().join("agent-1970-01-01.log"))
            .unwrap()
            .len();
        assert!(len <= MAX_DAY + 100, "{len}");
        assert!(len >= MAX_DAY - 1024 * 1024);
    }

    #[test]
    fn old_days_are_pruned_by_count_and_size() {
        let tmp = tempfile::tempdir().unwrap();
        // 20 small earlier days: only the latest 13 stay (+ today = 14).
        for d in 0..20 {
            std::fs::write(tmp.path().join(file_name(d)), b"x").unwrap();
        }
        std::fs::write(tmp.path().join("other.txt"), b"keep").unwrap();
        prune(tmp.path(), &file_name(20));
        let mut left: Vec<String> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left.len(), KEEP_DAYS - 1 + 1, "{left:?}");
        assert_eq!(left[0], file_name(7));
        assert!(left.contains(&"other.txt".to_owned()));

        // Size: three 20 MB days do not fit in 40 MB; the oldest goes.
        let tmp = tempfile::tempdir().unwrap();
        for d in 0..3 {
            let f = File::create(tmp.path().join(file_name(d))).unwrap();
            f.set_len(20 * 1024 * 1024).unwrap();
        }
        prune(tmp.path(), &file_name(3));
        assert!(!tmp.path().join(file_name(0)).exists());
        assert!(tmp.path().join(file_name(1)).exists());
        assert!(tmp.path().join(file_name(2)).exists());
    }
}
