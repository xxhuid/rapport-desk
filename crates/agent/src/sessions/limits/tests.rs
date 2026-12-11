use super::*;

const DEVICE: &str = "12345678901";

fn pw(pk: &Pk) -> Caller<'_> {
    Caller {
        pk,
        device_id: DEVICE,
        ip: None,
        kind: AuthKind::Password,
    }
}

fn dev(pk: &Pk) -> Caller<'_> {
    Caller {
        kind: AuthKind::Device,
        ..pw(pk)
    }
}

fn key(i: usize) -> Pk {
    let mut pk = [0; 32];
    pk[..8].copy_from_slice(&(i as u64).to_be_bytes());
    pk[31] = 0xFF;
    pk
}

fn begin(l: &AuthLimits, c: &Caller<'_>, now: Instant) -> Counted {
    match l.begin_attempt(c, now) {
        Ok(counted) => counted,
        Err(r) => panic!("attempt refused: {r:?}"),
    }
}

fn fail(l: &AuthLimits, pk: &Pk, now: Instant) {
    drop(begin(l, &pw(pk), now));
}

/// A code counted, checked and found wrong.
fn wrong_code(l: &AuthLimits, now: Instant) {
    l.begin_second_factor(now).expect("code allowed");
}

fn check(l: &AuthLimits, c: &Caller<'_>, now: Instant) -> Result<(), u32> {
    let mut st = l.lock();
    st.locked(c, l.now_ms(now))
}

fn locked_for(l: &AuthLimits, pk: &Pk, now: Instant) -> u32 {
    check(l, &pw(pk), now).expect_err("locked")
}

fn temp_file(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rapport-limits-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("auth-limits.toml")
}

/// A clock whose wall time starts at `base_ms` at the `Instant` `base`.
fn clock(base: Instant, base_ms: u64) -> Clock {
    Clock { base, base_ms }
}

// -- per key ---------------------------------------------------------------

#[test]
fn five_failures_lock_and_success_clears() {
    let l = AuthLimits::memory();
    let t0 = Instant::now();
    let pk = [1; 32];
    for _ in 0..MAX_FAILURES - 1 {
        assert_eq!(check(&l, &pw(&pk), t0), Ok(()));
        fail(&l, &pk, t0);
    }
    // A success in between resets the streak.
    begin(&l, &pw(&pk), t0).attempt.succeed();
    for _ in 0..MAX_FAILURES {
        fail(&l, &pk, t0);
    }
    let left = locked_for(&l, &pk, t0);
    assert!(left > 14 * 60 && left <= 15 * 60, "{left}");
    // Other controllers are not affected.
    assert_eq!(check(&l, &pw(&[2; 32]), t0), Ok(()));
}

#[test]
fn lockouts_double_up_to_a_day() {
    let l = AuthLimits::memory();
    let mut t = Instant::now();
    let pk = [7; 32];
    for _ in 0..MAX_FAILURES {
        fail(&l, &pk, t);
    }
    let mut expected = LOCKOUT;
    for _ in 0..10 {
        let left = locked_for(&l, &pk, t);
        assert_eq!(u64::from(left), expected.as_secs(), "lockout length");
        // Over: the next single failure locks again, for twice as long.
        t += expected;
        assert_eq!(check(&l, &pw(&pk), t), Ok(()));
        fail(&l, &pk, t);
        expected = (expected * 2).min(MAX_LOCKOUT);
    }
    assert_eq!(u64::from(locked_for(&l, &pk, t)), MAX_LOCKOUT.as_secs());
}

#[test]
fn a_quiet_day_resets_the_level() {
    let l = AuthLimits::memory();
    let t0 = Instant::now();
    let pk = [8; 32];
    for _ in 0..MAX_FAILURES {
        fail(&l, &pk, t0);
    }
    // 24 hours after the lockout ended: back to the first level, and the
    // streak starts from zero.
    let t1 = t0 + LOCKOUT + LEVEL_RESET;
    assert_eq!(check(&l, &pw(&pk), t0 + LOCKOUT), Ok(()));
    assert_eq!(check(&l, &pw(&pk), t1), Ok(()));
    for _ in 0..MAX_FAILURES - 1 {
        fail(&l, &pk, t1);
    }
    assert_eq!(check(&l, &pw(&pk), t1), Ok(()));
    fail(&l, &pk, t1);
    assert_eq!(u64::from(locked_for(&l, &pk, t1)), LOCKOUT.as_secs());
}

#[test]
fn an_attempt_in_progress_counts() {
    // Counted before KE1 is processed: an attacker who never sends KE3
    // still uses up attempts (review H1 of PR #28).
    let l = AuthLimits::memory();
    let t0 = Instant::now();
    let pending: Vec<_> = (0..MAX_FAILURES)
        .map(|_| begin(&l, &pw(&[3; 32]), t0))
        .collect();
    assert!(check(&l, &pw(&[3; 32]), t0).is_err());
    drop(pending);
}

#[test]
fn locked_keys_get_no_more_attempts() {
    // Review M1: sessions accepted before the lockout are refused at KE1.
    let l = AuthLimits::memory();
    let t0 = Instant::now();
    let pk = [4; 32];
    for _ in 0..MAX_FAILURES {
        fail(&l, &pk, t0);
    }
    assert!(matches!(
        l.begin_attempt(&pw(&pk), t0),
        Err(Refusal::Locked(_))
    ));
}

#[test]
fn a_success_does_not_lift_a_lockout() {
    // Review L6: an attempt that started before the lockout succeeds.
    let l = AuthLimits::memory();
    let t0 = Instant::now();
    let pk = [5; 32];
    let early = begin(&l, &pw(&pk), t0);
    for _ in 0..MAX_FAILURES - 1 {
        fail(&l, &pk, t0);
    }
    assert!(check(&l, &pw(&pk), t0).is_err());
    early.attempt.succeed();
    assert!(check(&l, &pw(&pk), t0).is_err());
}

#[test]
fn the_attempt_that_would_lock_may_still_succeed() {
    let l = AuthLimits::memory();
    let t0 = Instant::now();
    let pk = [6; 32];
    for _ in 0..MAX_FAILURES - 1 {
        fail(&l, &pk, t0);
    }
    let last = begin(&l, &pw(&pk), t0);
    assert!(check(&l, &pw(&pk), t0).is_err());
    last.attempt.succeed();
    assert_eq!(check(&l, &pw(&pk), t0), Ok(()));
}

#[test]
fn a_local_fault_is_withdrawn() {
    let l = AuthLimits::memory();
    let t0 = Instant::now();
    let pk = [9; 32];
    for _ in 0..MAX_FAILURES - 1 {
        fail(&l, &pk, t0);
    }
    let Counted { attempt, id } = begin(&l, &pw(&pk), t0);
    assert!(check(&l, &pw(&pk), t0).is_err());
    drop(attempt);
    l.withdraw(&pk, id);
    assert_eq!(check(&l, &pw(&pk), t0), Ok(()));
    // Withdrawing twice does nothing more.
    l.withdraw(&pk, id);
    fail(&l, &pk, t0);
    assert!(check(&l, &pw(&pk), t0).is_err());
    // And the lockout it lifted did not raise the level.
    assert_eq!(u64::from(locked_for(&l, &pk, t0)), LOCKOUT.as_secs());
}

// -- device-wide -----------------------------------------------------------

#[test]
fn fresh_keys_hit_the_global_limit() {
    let l = AuthLimits::memory();
    let t0 = Instant::now();
    for i in 0..GLOBAL_MAX_FAILURES {
        fail(&l, &key(i), t0);
    }
    let left = check(&l, &pw(&[0xEE; 32]), t0).unwrap_err();
    assert!(left > 9 * 60, "{left}");
    assert!(l.begin_attempt(&pw(&[0xEF; 32]), t0).is_err());
    assert_eq!(check(&l, &pw(&[0xEE; 32]), t0 + GLOBAL_LOCKOUT), Ok(()));
}

#[test]
fn trusted_devices_pass_device_wide_locks() {
    let l = AuthLimits::memory();
    let t0 = Instant::now();
    for i in 0..GLOBAL_MAX_FAILURES {
        fail(&l, &key(i), t0);
    }
    for _ in 0..SECOND_FACTOR_MAX {
        wrong_code(&l, t0);
    }
    let pk = [0x11; 32];
    assert!(check(&l, &pw(&pk), t0).is_err());
    assert_eq!(check(&l, &dev(&pk), t0), Ok(()));
    assert!(l.begin_attempt(&dev(&pk), t0).is_ok());
}

#[test]
fn device_failures_do_not_lock_the_key() {
    // Anyone can claim the owner's key; failing DEVICE logins in its name
    // must not lock the owner's trusted device out (design §2.4).
    let l = AuthLimits::memory();
    let t0 = Instant::now();
    let owner = [0x22; 32];
    for _ in 0..MAX_FAILURES * 2 {
        drop(begin(&l, &dev(&owner), t0));
    }
    assert_eq!(check(&l, &pw(&owner), t0), Ok(()));
    assert_eq!(check(&l, &dev(&owner), t0), Ok(()));
}

#[test]
fn the_global_window_slides() {
    let l = AuthLimits::memory();
    let t0 = Instant::now();
    for i in 0..GLOBAL_MAX_FAILURES - 1 {
        fail(&l, &key(i), t0);
    }
    let t1 = t0 + GLOBAL_WINDOW;
    fail(&l, &[0xAA; 32], t1);
    assert_eq!(check(&l, &pw(&[0xAB; 32]), t1), Ok(()));
    // Successful logins do not count either.
    for _ in 0..GLOBAL_MAX_FAILURES {
        begin(&l, &pw(&[0xAC; 32]), t1).attempt.succeed();
    }
    assert_eq!(check(&l, &pw(&[0xAB; 32]), t1), Ok(()));
}

// -- second factor ---------------------------------------------------------

#[test]
fn five_wrong_codes_in_a_day_lock_for_a_day() {
    let l = AuthLimits::memory();
    let mut rx = l.events().unwrap();
    let t0 = Instant::now();
    let pk = [0x33; 32];
    for i in 0..SECOND_FACTOR_MAX - 1 {
        // Spread over almost a day: still within the window.
        wrong_code(
            &l,
            t0 + Duration::from_secs(3600) * u32::try_from(i).unwrap(),
        );
    }
    let t1 = t0 + Duration::from_secs(23 * 3600);
    assert_eq!(check(&l, &pw(&pk), t1), Ok(()));
    wrong_code(&l, t1);
    let left = check(&l, &pw(&pk), t1).unwrap_err();
    assert_eq!(u64::from(left), SECOND_FACTOR_LOCKOUT.as_secs());
    let ev = rx.try_recv().unwrap();
    assert_eq!(ev.kind, LockoutKind::SecondFactor);
    assert_eq!(check(&l, &pw(&pk), t1 + SECOND_FACTOR_LOCKOUT), Ok(()));
}

#[test]
fn old_wrong_codes_age_out() {
    let l = AuthLimits::memory();
    let t0 = Instant::now();
    for _ in 0..SECOND_FACTOR_MAX - 1 {
        wrong_code(&l, t0);
    }
    let t1 = t0 + SECOND_FACTOR_WINDOW;
    wrong_code(&l, t1);
    assert_eq!(check(&l, &pw(&[0x34; 32]), t1), Ok(()));
}

// -- source IP ---------------------------------------------------------------

#[test]
fn ten_requests_a_minute_per_source() {
    let l = AuthLimits::memory();
    let t0 = Instant::now();
    let pk = [0x44; 32];
    let from = |ip: &str| Caller {
        ip: Some(ip.parse().unwrap()),
        ..pw(&pk)
    };
    for _ in 0..IP_MAX_REQUESTS {
        assert_eq!(l.admit(&from("198.51.100.7"), t0), Ok(()));
    }
    let left = l.admit(&from("198.51.100.7"), t0).unwrap_err();
    assert_eq!(u64::from(left), IP_WINDOW.as_secs());
    // The IPv4-mapped form is the same source.
    assert!(l.admit(&from("::ffff:198.51.100.7"), t0).is_err());
    // Another address is not affected; trusted devices are limited too.
    assert_eq!(l.admit(&from("198.51.100.8"), t0), Ok(()));
    let trusted = Caller {
        kind: AuthKind::Device,
        ..from("198.51.100.7")
    };
    assert!(l.admit(&trusted, t0).is_err());
    assert_eq!(l.admit(&from("198.51.100.7"), t0 + IP_WINDOW), Ok(()));
}

#[test]
fn ipv6_counts_per_64() {
    let l = AuthLimits::memory();
    let t0 = Instant::now();
    let pk = [0x45; 32];
    for i in 0..IP_MAX_REQUESTS {
        let ip = format!("2001:db8:1:2::{:x}", i + 1);
        let c = Caller {
            ip: Some(ip.parse().unwrap()),
            ..pw(&pk)
        };
        assert_eq!(l.admit(&c, t0), Ok(()));
    }
    let same64 = Caller {
        ip: Some("2001:db8:1:2:ffff::1".parse().unwrap()),
        ..pw(&pk)
    };
    assert!(l.admit(&same64, t0).is_err());
    let other64 = Caller {
        ip: Some("2001:db8:1:3::1".parse().unwrap()),
        ..pw(&pk)
    };
    assert_eq!(l.admit(&other64, t0), Ok(()));
}

#[test]
fn admit_also_checks_locks() {
    let l = AuthLimits::memory();
    let t0 = Instant::now();
    let pk = [0x46; 32];
    for _ in 0..MAX_FAILURES {
        fail(&l, &pk, t0);
    }
    assert!(l.admit(&pw(&pk), t0).is_err());
}

// -- persistence -------------------------------------------------------------

#[test]
fn locks_survive_a_restart() {
    let path = temp_file("restart");
    let t0 = Instant::now();
    let wall = 1_800_000_000_000;
    let pk = [0x55; 32];
    {
        let l = AuthLimits::open_with(&path, clock(t0, wall));
        for _ in 0..MAX_FAILURES {
            fail(&l, &pk, t0);
        }
        for _ in 0..SECOND_FACTOR_MAX - 1 {
            wrong_code(&l, t0);
        }
    }
    // Restarted five minutes later.
    let t1 = t0 + Duration::from_secs(300);
    let l = AuthLimits::open_with(&path, clock(t1, wall + 300_000));
    let left = locked_for(&l, &pk, t1);
    assert_eq!(u64::from(left), LOCKOUT.as_secs() - 300);
    // The level survived too: the next lockout is twice as long.
    let t2 = t0 + LOCKOUT;
    fail(&l, &pk, t2);
    assert_eq!(u64::from(locked_for(&l, &pk, t2)), 2 * LOCKOUT.as_secs());
    // And one more wrong code reaches the second-factor limit.
    wrong_code(&l, t1);
    assert!(check(&l, &pw(&[0x56; 32]), t1).is_err());
}

#[test]
fn an_attempt_in_progress_survives_a_crash() {
    // The failure is on disk before KE1 is processed: killing the agent
    // after KE2 does not erase it.
    let path = temp_file("crash");
    let t0 = Instant::now();
    let wall = 1_800_000_000_000;
    let pk = [0x57; 32];
    let l = AuthLimits::open_with(&path, clock(t0, wall));
    for _ in 0..MAX_FAILURES - 1 {
        fail(&l, &pk, t0);
    }
    let pending = begin(&l, &pw(&pk), t0);
    let after = AuthLimits::open_with(&path, clock(t0, wall));
    assert!(check(&after, &pw(&pk), t0).is_err());
    drop(pending);
}

#[test]
fn a_damaged_file_pauses_logins() {
    let path = temp_file("damaged");
    std::fs::write(&path, "this is not toml [[[").unwrap();
    let t0 = Instant::now();
    let l = AuthLimits::open_with(&path, clock(t0, 1_800_000_000_000));
    let left = check(&l, &pw(&[0x66; 32]), t0).unwrap_err();
    assert_eq!(u64::from(left), GLOBAL_LOCKOUT.as_secs());
    assert_eq!(check(&l, &dev(&[0x66; 32]), t0), Ok(()));
    let ev = l.events().unwrap().try_recv().unwrap();
    assert_eq!(ev.kind, LockoutKind::Global);
    // The file was rewritten and now parses.
    let again = AuthLimits::open_with(&path, clock(t0, 1_800_000_000_000));
    assert!(check(&again, &pw(&[0x66; 32]), t0).is_err());
}

#[test]
fn a_missing_file_is_a_clean_slate() {
    let path = temp_file("missing");
    let t0 = Instant::now();
    let l = AuthLimits::open_with(&path, clock(t0, 1_800_000_000_000));
    assert_eq!(check(&l, &pw(&[0x67; 32]), t0), Ok(()));
}

#[test]
fn a_clock_set_back_cannot_lock_for_longer() {
    let path = temp_file("clock");
    let t0 = Instant::now();
    let wall = 1_800_000_000_000;
    let pk = [0x77; 32];
    {
        let l = AuthLimits::open_with(&path, clock(t0, wall));
        for _ in 0..MAX_FAILURES {
            fail(&l, &pk, t0);
        }
        // The key's own failures count towards the device-wide limit.
        for i in 0..GLOBAL_MAX_FAILURES - MAX_FAILURES as usize {
            fail(&l, &key(i), t0);
        }
    }
    // The clock was set back a year.
    let year_ms = 365 * 24 * 3600 * 1000;
    let l = AuthLimits::open_with(&path, clock(t0, wall - year_ms));
    assert!(u64::from(locked_for(&l, &pk, t0)) <= MAX_LOCKOUT.as_secs());
    let global = check(&l, &pw(&[0x78; 32]), t0).unwrap_err();
    assert!(u64::from(global) <= GLOBAL_LOCKOUT.as_secs());
}

#[test]
fn a_failure_that_cannot_be_saved_refuses_the_login() {
    let path = temp_file("unwritable");
    let t0 = Instant::now();
    let l = AuthLimits::open_with(&path, clock(t0, 1_800_000_000_000));
    // A directory where the file should be: every write fails.
    std::fs::create_dir_all(&path).unwrap();
    assert!(matches!(
        l.begin_attempt(&pw(&[0x88; 32]), t0),
        Err(Refusal::Fault)
    ));
}

#[test]
fn saved_values_are_bounded() {
    // A hand-edited file cannot make the counters misbehave.
    let path = temp_file("bounds");
    let pk = [0x99; 32];
    std::fs::write(
        &path,
        format!(
            "version = 1\n[[keys]]\npk = \"{}\"\nfailures = 4000000000\nlevel = 4000000000\nlast_failure_ms = 1800000000000\n",
            hex(&pk)
        ),
    )
    .unwrap();
    let t0 = Instant::now();
    let l = AuthLimits::open_with(&path, clock(t0, 1_800_000_000_000));
    fail(&l, &pk, t0);
    assert_eq!(u64::from(locked_for(&l, &pk, t0)), MAX_LOCKOUT.as_secs());
}

// -- notices -------------------------------------------------------------------

#[test]
fn lockouts_are_reported_once() {
    let l = AuthLimits::memory();
    let mut rx = l.events().unwrap();
    assert!(l.events().is_none(), "taken once");
    let t0 = Instant::now();
    let pk = [0xAA; 32];
    for _ in 0..MAX_FAILURES {
        fail(&l, &pk, t0);
    }
    let ev = rx.try_recv().unwrap();
    assert_eq!(
        ev.kind,
        LockoutKind::Controller {
            device_id: DEVICE.into(),
            pk
        }
    );
    assert_eq!(u64::from(ev.retry_after_s), LOCKOUT.as_secs());
    assert!(rx.try_recv().is_err());
}

#[test]
fn balloons_are_throttled_per_kind() {
    let mut g = NoticeGate::default();
    let t0 = Instant::now();
    let c = LockoutKind::Controller {
        device_id: DEVICE.into(),
        pk: [0; 32],
    };
    assert!(g.allow(&c, t0));
    assert!(!g.allow(&c, t0 + Duration::from_secs(60)));
    assert!(g.allow(&LockoutKind::Global, t0));
    assert!(g.allow(&c, t0 + NOTICE_INTERVAL));
}

// -- review of PR #58 ----------------------------------------------------------

#[test]
fn codes_are_counted_before_they_are_checked() {
    // Finding 1: sessions parked at the code step submit together; the
    // sixth is refused before its code is looked at.
    let l = AuthLimits::memory();
    let t0 = Instant::now();
    let parked: Vec<_> = (0..SECOND_FACTOR_MAX)
        .map(|_| l.begin_second_factor(t0).expect("allowed"))
        .collect();
    assert!(matches!(l.begin_second_factor(t0), Err(Refusal::Locked(_))));
    assert!(check(&l, &pw(&[0x12; 32]), t0).is_err());
    drop(parked);
}

#[test]
fn a_right_code_is_withdrawn() {
    let l = AuthLimits::memory();
    let t0 = Instant::now();
    for _ in 0..SECOND_FACTOR_MAX - 1 {
        wrong_code(&l, t0);
    }
    // The owner's fifth try is right: it does not lock, and does not count.
    let fifth = l.begin_second_factor(t0).unwrap();
    l.withdraw_second_factor(fifth);
    assert_eq!(check(&l, &pw(&[0x13; 32]), t0), Ok(()));
    wrong_code(&l, t0);
    assert!(check(&l, &pw(&[0x13; 32]), t0).is_err());
    // A right code does not lift a lockout another code caused.
    let l2 = AuthLimits::memory();
    let early = l2.begin_second_factor(t0).unwrap();
    for _ in 0..SECOND_FACTOR_MAX - 1 {
        wrong_code(&l2, t0);
    }
    l2.withdraw_second_factor(early);
    assert!(check(&l2, &pw(&[0x13; 32]), t0).is_err());
}

#[test]
fn a_code_that_cannot_be_saved_is_not_checked() {
    let path = temp_file("code-unwritable");
    let t0 = Instant::now();
    let l = AuthLimits::open_with(&path, clock(t0, 1_800_000_000_000));
    std::fs::create_dir_all(&path).unwrap();
    assert_eq!(l.begin_second_factor(t0), Err(Refusal::Fault));
}

#[test]
fn counted_codes_survive_a_restart() {
    let path = temp_file("codes-restart");
    let t0 = Instant::now();
    let wall = 1_800_000_000_000;
    {
        let l = AuthLimits::open_with(&path, clock(t0, wall));
        // Counted, then the agent is killed before the check.
        for _ in 0..SECOND_FACTOR_MAX {
            let _ = l.begin_second_factor(t0).unwrap();
        }
    }
    let l = AuthLimits::open_with(&path, clock(t0, wall));
    assert!(check(&l, &pw(&[0x14; 32]), t0).is_err());
}

#[test]
fn a_full_address_table_stops_tracking_instead_of_refusing() {
    // Finding 3: thousands of sources must not shut everyone out.
    let l = AuthLimits::memory();
    let t0 = Instant::now();
    let pk = [0x15; 32];
    for i in 0..MAX_IPS {
        let ip = std::net::Ipv4Addr::from(0x0A00_0000 + u32::try_from(i).unwrap());
        let c = Caller {
            ip: Some(IpAddr::V4(ip)),
            kind: AuthKind::Device,
            ..pw(&pk)
        };
        assert_eq!(l.admit(&c, t0), Ok(()));
    }
    let newcomer = Caller {
        ip: Some("192.0.2.1".parse().unwrap()),
        kind: AuthKind::Device,
        ..pw(&pk)
    };
    assert_eq!(l.admit(&newcomer, t0), Ok(()));
}

#[test]
fn withdrawing_a_device_attempt_leaves_the_key_alone() {
    // Finding 4: a DEVICE attempt never counted against the key.
    let l = AuthLimits::memory();
    let t0 = Instant::now();
    let pk = [0x16; 32];
    for _ in 0..MAX_FAILURES - 1 {
        fail(&l, &pk, t0);
    }
    for _ in 0..3 {
        let Counted { attempt, id } = begin(&l, &dev(&pk), t0);
        drop(attempt);
        l.withdraw(&pk, id);
    }
    fail(&l, &pk, t0);
    assert!(check(&l, &pw(&pk), t0).is_err());
}
