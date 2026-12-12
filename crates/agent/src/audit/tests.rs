use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rapport_protocol::audit::{FailKind, Peer};

use super::*;

const DAY: u64 = MS_PER_DAY;
/// 2026-12-11 00:00 UTC.
const T0: u64 = 1_796_947_200_000;

struct Fixture {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
    head: PathBuf,
    now: Arc<AtomicU64>,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("audit");
        let head = tmp.path().join("audit-head.toml");
        Self {
            _tmp: tmp,
            dir,
            head,
            now: Arc::new(AtomicU64::new(T0)),
        }
    }

    fn open(&self) -> AuditLog {
        self.open_with(Retention::DEFAULT)
    }

    fn open_with(&self, r: Retention) -> AuditLog {
        let now = self.now.clone();
        AuditLog::open_with_clock(
            &self.dir,
            &self.head,
            r,
            "9.9.9",
            Box::new(move || now.load(Ordering::SeqCst)),
        )
    }

    fn advance(&self, ms: u64) {
        self.now.fetch_add(ms, Ordering::SeqCst);
    }

    fn set(&self, ms: u64) {
        self.now.store(ms, Ordering::SeqCst);
    }

    fn files(&self) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = fs::read_dir(&self.dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        v.sort();
        v
    }

    /// Every record on disk, oldest first.
    fn records(&self) -> Vec<Record> {
        self.raw_lines()
            .iter()
            .map(|l| Record::parse(l).unwrap())
            .collect()
    }

    fn raw_lines(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for f in self.files() {
            let data = fs::read(f).unwrap();
            out.extend(lines(&data).map(<[u8]>::to_vec));
        }
        out
    }

    fn events(&self) -> Vec<Event> {
        self.records().into_iter().map(|r| r.event).collect()
    }
}

fn failed(n: u8) -> Event {
    Event::AuthFailed {
        session: rapport_protocol::audit::hex(&[n; 16]),
        controller: Peer::new("12345678903", &[n; 32], Some("198.51.100.7"), None),
        kind: FailKind::Password,
    }
}

fn started(n: u8) -> Event {
    Event::SessionStarted {
        session: rapport_protocol::audit::hex(&[n; 16]),
        controller: Peer::new("12345678903", &[n; 32], None, None),
        auth: rapport_protocol::audit::AuthMethod::Password,
        grants: vec![rapport_protocol::audit::Grant::View],
    }
}

fn verify_disk(f: &Fixture) -> Option<u64> {
    let lines = f.raw_lines();
    rapport_protocol::audit::verify(lines.iter().map(Vec::as_slice))
}

#[test]
fn records_chain_across_restarts() {
    let f = Fixture::new();
    let log = f.open();
    log.record(started(1)).unwrap();
    log.stop();
    drop(log);
    let log = f.open();
    log.record(started(2)).unwrap();
    log.stop();
    let r = f.records();
    assert_eq!(
        r.iter().map(|r| r.seq).collect::<Vec<_>>(),
        (1..=6).collect::<Vec<_>>()
    );
    assert_eq!(r[0].prev, GENESIS);
    assert_eq!(
        r[3].event,
        Event::AgentStarted {
            version: "9.9.9".into(),
            unclean: false
        }
    );
    assert_eq!(verify_disk(&f), None);
    assert_eq!(log.page(0, 100).broken_at_seq, 0);
}

#[test]
fn a_run_without_agent_stopped_is_unclean() {
    let f = Fixture::new();
    let log = f.open();
    log.record(started(1)).unwrap();
    drop(log);
    let _log = f.open();
    assert_eq!(
        f.events()[2],
        Event::AgentStarted {
            version: "9.9.9".into(),
            unclean: true
        }
    );
}

#[test]
fn a_half_written_last_line_is_cut_without_breaking_the_chain() {
    let f = Fixture::new();
    let log = f.open();
    log.record(started(1)).unwrap();
    log.stop();
    drop(log);
    let file = f.files().pop().unwrap();
    let mut data = fs::read(&file).unwrap();
    data.extend_from_slice(br#"{"seq":4,"at_ms":1,"pre"#);
    fs::write(&file, data).unwrap();
    let log = f.open();
    assert_eq!(verify_disk(&f), None);
    assert_eq!(log.page(0, 100).broken_at_seq, 0);
    assert!(matches!(
        f.events()[3],
        Event::AgentStarted { unclean: true, .. }
    ));
}

#[test]
fn an_edited_record_is_reported_once_and_stays_reported() {
    let f = Fixture::new();
    let log = f.open();
    log.record(started(1)).unwrap();
    log.record(started(2)).unwrap();
    log.stop();
    drop(log);
    let file = f.files().pop().unwrap();
    let text = fs::read_to_string(&file).unwrap();
    let edited = text.replacen("\"password\"", "\"device\"", 1);
    assert_ne!(edited, text);
    fs::write(&file, edited).unwrap();

    let log = f.open();
    assert_eq!(log.page(0, 100).broken_at_seq, 3);
    log.stop();
    drop(log);
    let broken = |f: &Fixture| {
        f.events()
            .iter()
            .filter(|e| matches!(e, Event::AuditChainBroken { at_seq: 3 }))
            .count()
    };
    assert_eq!(broken(&f), 1);
    // Reported once, but the page keeps saying so.
    let log = f.open();
    assert_eq!(broken(&f), 1);
    assert_eq!(log.page(0, 100).broken_at_seq, 3);
}

#[test]
fn records_cut_off_while_the_agent_was_stopped_are_noticed() {
    let f = Fixture::new();
    let log = f.open();
    for i in 0..5 {
        log.record(started(i)).unwrap();
    }
    log.stop();
    drop(log);
    // Drop the last three lines (seq 5..=7).
    let file = f.files().pop().unwrap();
    let text = fs::read_to_string(&file).unwrap();
    let kept: Vec<&str> = text.lines().take(4).collect();
    fs::write(&file, format!("{}\n", kept.join("\n"))).unwrap();
    let log = f.open();
    // Reported at the first record after the gap (review L2).
    assert_eq!(log.page(0, 100).broken_at_seq, 8);
    // Numbering goes on after what the last run wrote.
    let r = f.records();
    assert_eq!(r[4].seq, 8);
    assert!(
        r.iter()
            .any(|r| matches!(r.event, Event::AuditChainBroken { at_seq: 8 }))
    );
}

#[test]
fn a_deleted_log_starts_over_but_is_noticed() {
    let f = Fixture::new();
    let log = f.open();
    log.record(started(1)).unwrap();
    log.stop();
    drop(log);
    fs::remove_dir_all(&f.dir).unwrap();
    let log = f.open();
    let page = log.page(0, 100);
    assert_eq!(page.broken_at_seq, 4);
    assert_eq!(f.records()[0].seq, 4);
    log.stop();
    drop(log);
    // Still said after the next restart (review L2).
    let log = f.open();
    assert_eq!(log.page(0, 100).broken_at_seq, 4);
}

#[test]
fn a_tail_cut_after_a_crash_is_noticed() {
    // Review M1: the head moves with every record, not only at a clean stop.
    let f = Fixture::new();
    let log = f.open();
    for i in 0..4 {
        log.record(started(i)).unwrap();
    }
    drop(log); // killed: no agent_stopped
    let file = f.files().pop().unwrap();
    let text = fs::read_to_string(&file).unwrap();
    let kept: Vec<&str> = text.lines().take(3).collect();
    fs::write(&file, format!("{}\n", kept.join("\n"))).unwrap();
    let log = f.open();
    assert_eq!(log.page(0, 100).broken_at_seq, 6);
}

#[test]
fn an_unreadable_head_is_a_break() {
    let f = Fixture::new();
    let log = f.open();
    log.record(started(1)).unwrap();
    log.stop();
    drop(log);
    fs::write(&f.head, "seq = \"lots\"").unwrap();
    let log = f.open();
    assert_eq!(log.page(0, 100).broken_at_seq, 4);
    // A head saying more than the limit is not believed either.
    log.stop();
    drop(log);
    fs::write(&f.head, format!("seq = {}", u64::MAX)).unwrap();
    let log = f.open();
    assert_ne!(log.page(0, 100).broken_at_seq, 0);
}

#[test]
fn the_oldest_file_deleted_by_hand_is_noticed() {
    // Review L3: only pruning may remove old files.
    let f = Fixture::new();
    let log = f.open();
    lock(&log.inner).file_bytes = 1_500;
    for i in 0..10 {
        log.record(started(i)).unwrap();
    }
    log.stop();
    drop(log);
    let files = f.files();
    let second = start_seq(files[1].file_name().unwrap().to_str().unwrap()).unwrap();
    fs::remove_file(&files[0]).unwrap();
    let log = f.open();
    assert_eq!(log.page(0, 100).broken_at_seq, second);
}

#[test]
fn an_overlong_line_is_a_break_and_does_not_stop_paging() {
    // Review L4.
    let f = Fixture::new();
    let log = f.open();
    log.record(started(1)).unwrap();
    log.record(started(2)).unwrap();
    log.stop();
    drop(log);
    let file = f.files().pop().unwrap();
    let text = fs::read_to_string(&file).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    lines[1] = lines[1].replace(
        "\"grants\":[",
        &format!("\"pad\":\"{}\",\"grants\":[", "x".repeat(70_000)),
    );
    fs::write(&file, format!("{}\n", lines.join("\n"))).unwrap();
    let log = f.open();
    let page = log.page(0, 100);
    assert_eq!(page.broken_at_seq, 2);
    let seqs: Vec<u64> = page
        .lines
        .iter()
        .map(|l| Record::parse(l).unwrap().seq)
        .collect();
    assert!(seqs.contains(&1) && !seqs.contains(&2), "{seqs:?}");
}

#[test]
fn a_huge_seq_does_not_wrap_the_numbering() {
    // Review L5.
    let f = Fixture::new();
    let log = f.open();
    log.record(started(1)).unwrap();
    log.stop();
    drop(log);
    let file = f.files().pop().unwrap();
    let text = fs::read_to_string(&file).unwrap();
    fs::write(
        &file,
        text.replacen("\"seq\":3,", &format!("\"seq\":{},", u64::MAX), 1),
    )
    .unwrap();
    let log = f.open();
    assert_ne!(log.page(0, 100).broken_at_seq, 0);
    log.record(started(2)).unwrap();
    let last = f.records().pop().unwrap();
    assert!(last.seq > 3 && last.seq <= rapport_protocol::audit::SEQ_LIMIT + 1);
}

#[test]
fn an_unreadable_file_is_a_break_not_a_refusal() {
    // Review M2: a file that cannot be read is skipped and reported.
    let f = Fixture::new();
    let log = f.open();
    log.record(started(1)).unwrap();
    log.stop();
    drop(log);
    // A directory where the next file would be: it cannot be read.
    fs::create_dir(f.dir.join(file_name(4))).unwrap();
    let log = f.open();
    assert_eq!(log.page(0, 100).broken_at_seq, 4);
    log.record(started(2)).unwrap();
}

#[test]
fn a_failed_open_is_tried_again() {
    // Review M2: no restart needed once the directory is usable.
    let f = Fixture::new();
    fs::create_dir_all(f.dir.parent().unwrap()).unwrap();
    fs::write(&f.dir, b"in the way").unwrap();
    let log = f.open();
    assert!(log.record(started(1)).is_err());
    fs::remove_file(&f.dir).unwrap();
    // Not before the retry interval...
    assert!(log.record(started(1)).is_err());
    f.advance(RETRY_MS);
    // ...then it opens, writes agent_started, and this record.
    log.record(started(2)).unwrap();
    let ev = f.events();
    assert!(matches!(ev[0], Event::AgentStarted { .. }));
    assert_eq!(ev.last(), Some(&started(2)));
}

#[test]
fn files_rotate_and_the_chain_crosses_them() {
    let f = Fixture::new();
    let log = f.open();
    lock(&log.inner).file_bytes = 2_000;
    for i in 0..20 {
        log.record(started(i)).unwrap();
    }
    log.stop();
    let files = f.files();
    assert!(files.len() > 3, "{files:?}");
    for p in &files {
        assert!(fs::metadata(p).unwrap().len() <= 2_000);
    }
    // Each file is named after its first record.
    let first = Record::parse(lines(&fs::read(&files[1]).unwrap()).next().unwrap()).unwrap();
    assert_eq!(
        files[1].file_name().unwrap().to_str().unwrap(),
        file_name(first.seq)
    );
    assert_eq!(verify_disk(&f), None);
}

#[test]
fn old_files_go_after_the_retention_period() {
    let f = Fixture::new();
    let log = f.open();
    lock(&log.inner).file_bytes = 1_500;
    for i in 0..10 {
        log.record(started(i)).unwrap();
    }
    f.advance(181 * DAY);
    for i in 0..10 {
        log.record(started(i)).unwrap();
    }
    let records = f.records();
    // Only the file that was being written when the time came keeps
    // some of the old records.
    assert!(records.iter().filter(|r| r.at_ms == T0).count() < 4);
    let pruned = records
        .iter()
        .find(|r| {
            matches!(
                r.event,
                Event::AuditPruned {
                    why: PruneReason::Age,
                    ..
                }
            )
        })
        .unwrap();
    let Event::AuditPruned { up_to_seq, .. } = pruned.event else {
        unreachable!()
    };
    assert_eq!(up_to_seq + 1, records[0].seq);
    // What is left still verifies from its new start.
    assert_eq!(verify_disk(&f), None);
}

#[test]
fn a_clock_set_back_deletes_nothing() {
    let f = Fixture::new();
    let log = f.open();
    lock(&log.inner).file_bytes = 1_500;
    for i in 0..10 {
        log.record(started(i)).unwrap();
    }
    let before = f.files().len();
    f.set(T0 - 400 * DAY);
    for i in 0..10 {
        log.record(started(i)).unwrap();
    }
    assert!(f.files().len() > before);
    assert_eq!(f.records()[0].seq, 1);
}

#[test]
fn the_oldest_files_go_past_the_size_limit_but_never_the_current_one() {
    let f = Fixture::new();
    let log = f.open();
    {
        let mut i = lock(&log.inner);
        i.file_bytes = 1_500;
        i.max_bytes = 4_000;
    }
    for i in 0..30 {
        log.record(started(i)).unwrap();
    }
    let total: u64 = f
        .files()
        .iter()
        .map(|p| fs::metadata(p).unwrap().len())
        .sum();
    assert!(total <= 4_000 + 1_500, "{total}");
    assert!(f.events().iter().any(|e| matches!(
        e,
        Event::AuditPruned {
            why: PruneReason::Size,
            ..
        }
    )));
    assert_ne!(f.records()[0].seq, 1);

    // A single file over the limit stays.
    let mut i = lock(&log.inner);
    i.max_bytes = 1;
    i.prune(T0);
    assert_eq!(i.files.len(), 1);
}

#[test]
fn failed_logins_beyond_the_limit_become_one_summary() {
    let f = Fixture::new();
    let log = f.open();
    for i in 0..100u32 {
        log.record(failed(u8::try_from(i % 200).unwrap())).unwrap();
    }
    // Requests a lockout refused count too.
    log.refused();
    log.refused();
    let written = |f: &Fixture| {
        f.events()
            .iter()
            .filter(|e| matches!(e, Event::AuthFailed { .. }))
            .count()
    };
    assert_eq!(written(&f), FAILURES_PER_MINUTE as usize);
    // The next minute: the summary first, then the new record.
    f.advance(60_000);
    log.record(started(1)).unwrap();
    let ev = f.events();
    let n = ev.len();
    assert_eq!(
        ev[n - 2],
        Event::AuthFailedSummary {
            count: 82,
            from_minute_ms: T0
        }
    );
    // A new minute has its own budget.
    log.record(failed(1)).unwrap();
    assert_eq!(written(&f), FAILURES_PER_MINUTE as usize + 1);
}

#[test]
fn stopping_writes_the_pending_summary() {
    let f = Fixture::new();
    let log = f.open();
    for _ in 0..25 {
        log.record(failed(1)).unwrap();
    }
    log.stop();
    let ev = f.events();
    assert_eq!(
        ev[ev.len() - 2],
        Event::AuthFailedSummary {
            count: 5,
            from_minute_ms: T0
        }
    );
    assert_eq!(ev[ev.len() - 1], Event::AgentStopped {});
}

#[test]
fn without_a_usable_directory_every_write_fails_and_says_so() {
    let f = Fixture::new();
    fs::create_dir_all(f.dir.parent().unwrap()).unwrap();
    fs::write(&f.dir, b"a file, not a directory").unwrap();
    let log = f.open();
    let mut problems = log.problems().unwrap();
    assert!(log.problems().is_none());
    assert!(matches!(
        log.record(started(1)),
        Err(AuditError::Unavailable)
    ));
    assert!(problems.try_recv().is_ok());
    let page = log.page(0, 10);
    assert!(page.lines.is_empty() && !page.more);
}

#[test]
fn pages_go_back_from_the_newest() {
    let f = Fixture::new();
    let log = f.open();
    lock(&log.inner).file_bytes = 1_500;
    for i in 0..30 {
        log.record(started(i)).unwrap();
    }
    // 1 (agent_started) + 30, plus pruning records: none at this size.
    let seq = |l: &Vec<u8>| Record::parse(l).unwrap().seq;
    let p = log.page(0, 10);
    assert_eq!(p.lines.len(), 10);
    assert!(p.more);
    assert_eq!(seq(&p.lines[0]), 31);
    assert_eq!(seq(&p.lines[9]), 22);
    let p2 = log.page(22, 10);
    assert_eq!(seq(&p2.lines[0]), 21);
    let all = log.page(5, 100);
    assert_eq!(all.lines.len(), 4);
    assert!(!all.more);
    assert_eq!(all.oldest_seq, 1);
    assert_eq!(all.oldest_at_ms, T0);
    // The limit is capped.
    assert_eq!(log.page(0, 10_000).lines.len(), 31);
    assert_eq!(log.page(0, 0).lines.len(), 1);
}

#[test]
fn a_page_fits_in_one_ipc_frame() {
    use prost::Message as _;
    let f = Fixture::new();
    let log = f.open();
    for i in 0..400u32 {
        log.record(Event::ControlSwitched {
            old_session: rapport_protocol::audit::hex(&[0xff; 16]),
            old_controller: Peer::new(
                "12345678903",
                &[0xff; 32],
                Some("2001:db8::ffff:ffff:ffff"),
                Some("DE"),
            ),
            new_session: rapport_protocol::audit::hex(&i.to_be_bytes()),
            new_controller: Peer::new(
                "12345678903",
                &[0xee; 32],
                Some("2001:db8::eeee:eeee:eeee"),
                Some("CN"),
            ),
            why: rapport_protocol::audit::SwitchReason::Idle,
        })
        .unwrap();
    }
    let page = log.page(0, 100);
    assert!(page.more);
    let msg = rapport_protocol::v1::IpcMessage {
        request_id: u64::MAX,
        body: Some(rapport_protocol::v1::ipc_message::Body::AuditLogPage(page)),
    };
    assert!(msg.encoded_len() <= 65_792, "{}", msg.encoded_len());
}

#[test]
fn a_changed_retention_is_recorded() {
    let f = Fixture::new();
    let log = f.open();
    log.stop();
    drop(log);
    let r = Retention {
        keep_days: 1,
        max_mb: 20,
    };
    let _log = f.open_with(r);
    assert!(f.events().contains(&Event::AuditPolicyChanged {
        from: Retention::DEFAULT,
        to: Retention {
            keep_days: 30,
            max_mb: 20
        },
        source: PolicySource::Config,
    }));
}

#[test]
fn names_are_parsed_strictly() {
    assert_eq!(start_seq("audit-0000000001.jsonl"), Some(1));
    assert_eq!(start_seq(&file_name(1_234)), Some(1_234));
    assert_eq!(start_seq("audit-1.jsonl"), None);
    assert_eq!(start_seq("audit-000000000x.jsonl"), None);
    assert_eq!(start_seq("audit-0000000001.jsonl.tmp"), None);
}
