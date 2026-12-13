//! Controller list tests (`docs/stage2-trusted-devices-design.md` §3, §10).

use std::sync::Arc;

use rapport_keystore::MemoryStore;

use super::*;

const NOW: u64 = 1_800_000_000;
const ID: &str = "12345678903";

struct Fixture {
    _tmp: tempfile::TempDir,
    path: PathBuf,
    key: Arc<IdentityKey>,
    store: Arc<dyn SecretStore>,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("controllers.json");
        Self {
            _tmp: tmp,
            path,
            key: Arc::new(IdentityKey::generate().unwrap()),
            store: Arc::new(MemoryStore::default()),
        }
    }

    fn open(&self) -> ControllerList {
        ControllerList::open(
            &self.path,
            self.key.clone(),
            self.store.clone(),
            DEFAULT_EXPIRE_DAYS,
        )
    }
}

fn pk(n: u8) -> Pk {
    IdentityKey::from_secret_bytes(&[n; 32])
        .unwrap()
        .public_key()
        .to_bytes()
}

const OK: OptionContext = OptionContext {
    totp_enabled: true,
    remote_session_active: false,
};

#[test]
fn empty_list_allows_everyone_and_trusts_nobody() {
    let f = Fixture::new();
    let l = f.open();
    assert_eq!(l.invalid(), None);
    assert!(l.allows(&pk(1)));
    assert!(l.trusted_key(&pk(1)).is_none());
    assert!(!l.self_join());
}

#[test]
fn trusted_entries_survive_a_restart() {
    let f = Fixture::new();
    let l = f.open();
    assert_eq!(
        l.add_trusted(&pk(1), "Laptop", ID, AddedHow::LocalConfirm, NOW),
        Ok(Added::New)
    );
    assert_eq!(
        l.add_trusted(&pk(1), "Laptop", ID, AddedHow::LocalConfirm, NOW),
        Ok(Added::AlreadyTrusted)
    );
    let l = f.open();
    assert_eq!(l.invalid(), None);
    let k = l.trusted_key(&pk(1)).unwrap();
    assert_eq!(k.to_bytes(), pk(1));
    assert!(l.trusted_key(&pk(2)).is_none());
    assert_eq!(l.snapshot().entries[0].name, "Laptop");
}

#[test]
fn allowed_entries_do_not_give_device_access() {
    let f = Fixture::new();
    let l = f.open();
    l.add_allowed(&pk(2), "", ID, NOW).unwrap();
    assert!(l.trusted_key(&pk(2)).is_none());
    // Upgraded by a later trust request.
    assert_eq!(
        l.add_trusted(&pk(2), "x", ID, AddedHow::SelfJoin, NOW),
        Ok(Added::Upgraded)
    );
    assert!(l.trusted_key(&pk(2)).is_some());
    // The empty name became the device ID.
    assert_eq!(l.snapshot().entries[0].name, ID);
}

#[test]
fn allowlist_admits_only_listed_controllers() {
    let f = Fixture::new();
    let l = f.open();
    l.add_trusted(&pk(1), "a", ID, AddedHow::LocalConfirm, NOW)
        .unwrap();
    l.add_allowed(&pk(2), "b", ID, NOW).unwrap();
    l.set_allowlist(true).unwrap();
    assert!(l.allows(&pk(1)));
    assert!(l.allows(&pk(2)));
    assert!(!l.allows(&pk(3)));
    l.set_allowlist(false).unwrap();
    assert!(l.allows(&pk(3)));
}

#[test]
fn edited_file_is_rejected_and_fails_safe() {
    let f = Fixture::new();
    let l = f.open();
    l.add_trusted(&pk(1), "a", ID, AddedHow::LocalConfirm, NOW)
        .unwrap();
    l.set_allowlist(true).unwrap();
    drop(l);

    // Change one character of the signed body (as with Notepad).
    let mut file: File = serde_json::from_slice(&std::fs::read(&f.path).unwrap()).unwrap();
    let mut body = unhex(&file.body).unwrap();
    let at = body.iter().position(|b| *b == b'a').unwrap();
    body[at] = b'b';
    file.body = audit::hex(&body);
    std::fs::write(&f.path, serde_json::to_vec(&file).unwrap()).unwrap();

    let l = f.open();
    assert_eq!(l.invalid(), Some(InvalidReason::BadSignature));
    // Nobody is trusted, and the allow list is off (decision 4).
    assert!(l.trusted_key(&pk(1)).is_none());
    assert!(l.allows(&pk(3)));
    assert_eq!(
        l.add_trusted(&pk(2), "x", ID, AddedHow::SelfJoin, NOW),
        Err(ListError::Invalid(InvalidReason::BadSignature))
    );
    // The file is left as it was until the owner resets.
    assert!(std::fs::read(&f.path).unwrap().len() > 10);
    l.reset().unwrap();
    assert_eq!(l.invalid(), None);
    assert_eq!(f.open().invalid(), None);
    assert!(f.open().trusted_key(&pk(1)).is_none());
}

#[test]
fn an_older_copy_put_back_is_rejected() {
    let f = Fixture::new();
    let l = f.open();
    l.add_trusted(&pk(1), "a", ID, AddedHow::LocalConfirm, NOW)
        .unwrap();
    let old = std::fs::read(&f.path).unwrap();
    l.remove(&pk(1)).unwrap();
    drop(l);
    std::fs::write(&f.path, &old).unwrap();
    let l = f.open();
    assert_eq!(l.invalid(), Some(InvalidReason::RolledBack));
    assert!(l.trusted_key(&pk(1)).is_none());
}

#[test]
fn a_list_from_another_device_key_is_rejected() {
    let f = Fixture::new();
    f.open()
        .add_trusted(&pk(1), "a", ID, AddedHow::LocalConfirm, NOW)
        .unwrap();
    let other = ControllerList::open(
        &f.path,
        Arc::new(IdentityKey::generate().unwrap()),
        f.store.clone(),
        DEFAULT_EXPIRE_DAYS,
    );
    // Signed with the other key: the signature fails first.
    assert_eq!(other.invalid(), Some(InvalidReason::BadSignature));
}

#[test]
fn deleted_file_with_a_counter_is_missing() {
    let f = Fixture::new();
    f.open()
        .add_trusted(&pk(1), "a", ID, AddedHow::LocalConfirm, NOW)
        .unwrap();
    std::fs::remove_file(&f.path).unwrap();
    assert_eq!(f.open().invalid(), Some(InvalidReason::Missing));
}

#[test]
fn interrupted_save_one_ahead_is_accepted() {
    let f = Fixture::new();
    let l = f.open();
    l.add_trusted(&pk(1), "a", ID, AddedHow::LocalConfirm, NOW)
        .unwrap();
    // The file was written but the counter was not.
    f.store
        .store(SecretName::ControllerListCounter, &0u64.to_be_bytes())
        .unwrap();
    drop(l);
    let l = f.open();
    assert_eq!(l.invalid(), None);
    assert!(l.trusted_key(&pk(1)).is_some());
    // And the counter caught up.
    assert_eq!(read_counter(&*f.store), Ok(Some(1)));
    // Two ahead is not an interruption.
    f.store
        .store(SecretName::ControllerListCounter, &5u64.to_be_bytes())
        .unwrap();
    assert_eq!(f.open().invalid(), Some(InvalidReason::RolledBack));
}

#[test]
fn oversized_and_malformed_files_are_rejected() {
    let f = Fixture::new();
    f.open().set_allowlist(true).unwrap();
    std::fs::write(&f.path, vec![b' '; MAX_FILE_BYTES as usize + 1]).unwrap();
    assert_eq!(f.open().invalid(), Some(InvalidReason::TooLarge));
    std::fs::write(&f.path, b"{not json").unwrap();
    assert_eq!(f.open().invalid(), Some(InvalidReason::Malformed));
    std::fs::write(&f.path, br#"{"body":"zz","sig":"00"}"#).unwrap();
    assert_eq!(f.open().invalid(), Some(InvalidReason::Malformed));
}

#[test]
fn list_is_capped() {
    let f = Fixture::new();
    let l = f.open();
    for n in 0..MAX_ENTRIES {
        l.add_allowed(&pk(n as u8 + 1), "", ID, NOW).unwrap();
    }
    assert_eq!(
        l.add_trusted(&pk(200), "x", ID, AddedHow::SelfJoin, NOW),
        Err(ListError::Full)
    );
    assert_eq!(l.add_allowed(&pk(201), "", ID, NOW), Err(ListError::Full));
}

/// Review of PR #72, M1: the ID comes from the signaling server; a huge
/// one must not fill the signed list and block every later change.
#[test]
fn device_ids_are_checked_and_stored_canonically() {
    let f = Fixture::new();
    let l = f.open();
    let huge = "1".repeat(40_000);
    for bad in [
        huge.as_str(),
        "",
        "12345678904",
        "0123456789",
        "1234567890x",
    ] {
        assert_eq!(
            l.add_trusted(&pk(1), "x", bad, AddedHow::LocalConfirm, NOW),
            Err(ListError::BadDeviceId)
        );
        assert_eq!(
            l.add_allowed(&pk(1), "x", bad, NOW),
            Err(ListError::BadDeviceId)
        );
    }
    assert!(l.snapshot().entries.is_empty());
    l.add_trusted(&pk(1), "", "123-4567-8903", AddedHow::LocalConfirm, NOW)
        .unwrap();
    let e = &l.snapshot().entries[0];
    assert_eq!(e.device_id, ID);
    assert_eq!(e.name, ID, "the fallback name is the canonical ID");
    // Removing still works.
    l.remove(&pk(1)).unwrap();
}

#[test]
fn unused_trusted_devices_expire_and_allowed_ones_stay() {
    let f = Fixture::new();
    let l = f.open();
    l.add_trusted(&pk(1), "old", ID, AddedHow::LocalConfirm, NOW)
        .unwrap();
    l.add_trusted(&pk(2), "used", ID, AddedHow::LocalConfirm, NOW)
        .unwrap();
    l.add_allowed(&pk(3), "allowed", ID, NOW).unwrap();
    let later = NOW + 91 * DAY_S;
    l.touch(&pk(2), later - DAY_S).unwrap();
    let gone = l.expire(later).unwrap();
    assert_eq!(gone.len(), 1);
    assert_eq!(gone[0].name, "old");
    assert!(l.trusted_key(&pk(1)).is_none());
    assert!(l.trusted_key(&pk(2)).is_some());
    assert_eq!(l.snapshot().entries.len(), 2);
    // Nothing more to do: no write.
    assert!(l.expire(later).unwrap().is_empty());
}

#[test]
fn expiry_days_are_clamped() {
    let f = Fixture::new();
    let l = ControllerList::open(&f.path, f.key.clone(), f.store.clone(), 1);
    l.add_trusted(&pk(1), "a", ID, AddedHow::LocalConfirm, NOW)
        .unwrap();
    // 1 day was raised to the 7-day minimum.
    assert!(l.expire(NOW + 3 * DAY_S).unwrap().is_empty());
    assert_eq!(l.expire(NOW + 8 * DAY_S).unwrap().len(), 1);
}

#[test]
fn self_join_rules() {
    let f = Fixture::new();
    let l = f.open();
    let no_totp = OptionContext {
        totp_enabled: false,
        ..OK
    };
    let remote = OptionContext {
        remote_session_active: true,
        ..OK
    };
    assert_eq!(l.set_self_join(true, no_totp), Err(ListError::TotpRequired));
    assert_eq!(
        l.set_self_join(true, remote),
        Err(ListError::RemoteSessionActive)
    );
    assert!(!l.self_join());
    l.set_self_join(true, OK).unwrap();
    assert!(l.self_join());
    // Turning it off is allowed remotely and without TOTP.
    l.set_self_join(false, remote).unwrap();
    assert!(!l.self_join());
    // Turning TOTP off turns self-join off.
    l.set_self_join(true, OK).unwrap();
    assert_eq!(l.on_totp_disabled(), Ok(true));
    assert!(!l.self_join());
    assert_eq!(l.on_totp_disabled(), Ok(false));
}

#[test]
fn remove_rename_and_remove_all_trusted() {
    let f = Fixture::new();
    let l = f.open();
    l.add_trusted(&pk(1), "a", ID, AddedHow::LocalConfirm, NOW)
        .unwrap();
    l.add_trusted(&pk(2), "b", ID, AddedHow::LocalConfirm, NOW)
        .unwrap();
    l.add_allowed(&pk(3), "c", ID, NOW).unwrap();
    l.rename(&pk(3), "  Office\u{7}  ").unwrap();
    assert_eq!(l.snapshot().entries[2].name, "Office");
    assert_eq!(l.remove(&pk(9)), Err(ListError::NotFound));
    assert_eq!(l.remove(&pk(1)).unwrap().name, "a");
    let gone = l.remove_all_trusted().unwrap();
    assert_eq!(gone.len(), 1);
    assert_eq!(l.snapshot().entries.len(), 1);
    assert_eq!(l.snapshot().entries[0].level, Level::Allowed);
}

#[test]
fn names_are_cleaned() {
    assert_eq!(clean_name("  Pat's PC\n", ID), "Pat's PC");
    assert_eq!(clean_name("\u{1b}[31m", ID), "[31m");
    assert_eq!(clean_name("   ", ID), ID);
    assert_eq!(
        clean_name(&"é".repeat(100), ID).chars().count(),
        MAX_NAME_CHARS
    );
}

#[test]
fn failed_save_changes_nothing() {
    let f = Fixture::new();
    let l = f.open();
    // A directory where the file should be: the write fails.
    std::fs::create_dir(&f.path).unwrap();
    assert!(matches!(
        l.add_trusted(&pk(1), "a", ID, AddedHow::LocalConfirm, NOW),
        Err(ListError::Io(_))
    ));
    assert!(l.trusted_key(&pk(1)).is_none());
}

#[test]
fn recent_controllers_keep_the_latest_distinct_ones() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("recent-controllers.json");
    let r = RecentControllers::open(&path);
    for n in 0..25u8 {
        r.note(&pk(n), ID, Outcome::Failed, NOW + u64::from(n));
    }
    r.note(&pk(3), "not an id", Outcome::NotAllowed, NOW + 100);
    let list = RecentControllers::open(&path).list();
    assert_eq!(list.len(), MAX_RECENT);
    assert_eq!(list[0].pk, audit::hex(&pk(3)));
    assert_eq!(list[0].device_id, "?");
    assert_eq!(list[0].outcome, Outcome::NotAllowed);
    assert_eq!(
        list.iter().filter(|e| e.pk == audit::hex(&pk(3))).count(),
        1
    );
    // Garbage on disk is ignored.
    std::fs::write(&path, b"[{]").unwrap();
    assert!(RecentControllers::open(&path).list().is_empty());
}
