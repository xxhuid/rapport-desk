use std::sync::Arc;

use rapport_crypto::IdentityKey;
use rapport_keystore::MemoryStore;
use rapport_protocol::v1::{
    GetAuthSettings, RegenerateRecoveryCodes, SetInviteCode, SetPassword, TotpBegin, TotpCancel,
    TotpConfirm, TotpDisable,
};

use super::*;
use crate::auth_store::tests::code_at;
use crate::sessions::hooks::MemoryAudit;
use crate::signal::InviteSource;
use crate::tests::MemIds;
use rapport_session::establish::SecondFactor;

const ID: &str = "12345678903";
const PW: &str = "correct horse battery staple";
const PW2: &str = "lantern orchid velvet canyon";

struct Fixture {
    _dir: tempfile::TempDir,
    file: PathBuf,
    store: Arc<dyn SecretStore>,
    key: IdentityKey,
    ids: Arc<MemIds>,
    invite: Arc<InviteFile>,
    audit: Arc<MemoryAudit>,
    s: Settings,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("settings.toml");
        let store: Arc<dyn SecretStore> = Arc::new(MemoryStore::default());
        let key = IdentityKey::generate().unwrap();
        let ids = Arc::new(MemIds::default());
        ids.set_device_id(Some(ID.into())).unwrap();
        let invite = Arc::new(InviteFile::new(None, dir.path().join("agent.toml")));
        let audit = Arc::new(MemoryAudit::default());
        let s = Self::open(&store, &key, &ids, &invite, &file).with_audit(audit.clone());
        Self {
            _dir: dir,
            file,
            store,
            key,
            ids,
            invite,
            audit,
            s,
        }
    }

    fn open(
        store: &Arc<dyn SecretStore>,
        key: &IdentityKey,
        ids: &Arc<MemIds>,
        invite: &Arc<InviteFile>,
        file: &std::path::Path,
    ) -> Settings {
        Settings::new(
            store.clone(),
            key.public_key(),
            ids.clone(),
            Some(invite.clone()),
            file.to_owned(),
        )
    }

    /// As after an agent restart.
    fn reopen(&mut self) {
        self.s = Self::open(&self.store, &self.key, &self.ids, &self.invite, &self.file)
            .with_audit(self.audit.clone());
    }

    fn call(&self, body: Body, now: u64) -> Reply {
        self.s.handle(body, false, now)
    }

    fn settings(&self, now: u64) -> AuthSettings {
        match self.call(Body::GetAuthSettings(GetAuthSettings {}), now) {
            Ok(Body::AuthSettings(a)) => a,
            other => panic!("{other:?}"),
        }
    }

    fn set_pw(&self, current: &str, new: &str, now: u64) -> Reply {
        self.call(
            Body::SetPassword(SetPassword {
                current_password: current.into(),
                new_password: new.into(),
            }),
            now,
        )
    }

    fn begin(&self, current: &str, now: u64) -> Reply {
        self.call(
            Body::TotpBegin(TotpBegin {
                current_password: current.into(),
            }),
            now,
        )
    }

    /// Starts TOTP setup and returns the pending ID and a valid code.
    fn begin_ok(&self, now: u64) -> (Vec<u8>, String) {
        let Ok(Body::TotpPending(p)) = self.begin(PW, now) else {
            panic!("TOTP setup did not start");
        };
        assert!(p.otpauth_uri.starts_with("otpauth://totp/"));
        assert_eq!(p.expires_at_s, now + PENDING_S);
        let inner = self.s.lock();
        let code = code_at(&inner.pending.as_ref().unwrap().secret, now);
        (p.pending_id, code)
    }

    fn confirm(&self, id: &[u8], code: &str, now: u64) -> Reply {
        self.call(
            Body::TotpConfirm(TotpConfirm {
                pending_id: id.to_vec(),
                code: code.into(),
            }),
            now,
        )
    }
}

fn code(r: &Reply) -> ErrorCode {
    match r {
        Err(e) => ErrorCode::try_from(e.code).unwrap(),
        Ok(b) => panic!("expected an error, got {b:?}"),
    }
}

fn arg<'a>(r: &'a Reply, key: &str) -> &'a str {
    match r {
        Err(e) => e.args.get(key).map(String::as_str).unwrap_or(""),
        Ok(_) => "",
    }
}

fn ok(r: &Reply) {
    assert!(matches!(r, Ok(Body::Ok(_))), "{r:?}");
}

const T: u64 = 1_800_000_000;

#[test]
fn first_password_needs_no_current_one_and_is_checked() {
    let f = Fixture::new();
    let a = f.settings(T);
    assert!(!a.password_set && !a.totp_enabled && !a.settings_locked);
    assert_eq!(a.password_set_at_s, 0);

    let r = f.set_pw("", "short", T);
    assert_eq!(code(&r), ErrorCode::PasswordRejected);
    assert_eq!(arg(&r, "rule"), "too_short");
    let r = f.set_pw("", "password1234", T);
    assert_eq!(arg(&r, "rule"), "too_weak");
    assert!(!arg(&r, "score").is_empty());
    let r = f.set_pw("", "my id is 123-4567-8903 ok", T);
    assert_eq!(arg(&r, "rule"), "contains_device_id");
    assert!(!f.settings(T).password_set);

    ok(&f.set_pw("", PW, T));
    let a = f.settings(T);
    assert!(a.password_set);
    assert_eq!(a.password_set_at_s, T);
    // The stored record opens with the password.
    let record = auth_store::load_password(&*f.store, &f.key.public_key())
        .unwrap()
        .unwrap();
    assert!(
        record
            .verify_locally(PW.as_bytes(), &f.key.public_key())
            .unwrap()
    );
}

#[test]
fn the_password_is_stored_in_nfc() {
    let f = Fixture::new();
    let decomposed = "cafe\u{301} au lait tre\u{300}s chaud";
    let composed = "caf\u{e9} au lait tr\u{e8}s chaud";
    ok(&f.set_pw("", decomposed, T));
    let record = auth_store::load_password(&*f.store, &f.key.public_key())
        .unwrap()
        .unwrap();
    assert!(
        record
            .verify_locally(composed.as_bytes(), &f.key.public_key())
            .unwrap()
    );
    // And the current password is normalized too.
    ok(&f.set_pw(composed, PW, T));
}

#[test]
fn changing_the_password_needs_the_current_one() {
    let f = Fixture::new();
    ok(&f.set_pw("", PW, T));
    let r = f.set_pw("", PW2, T + 1);
    assert_eq!(code(&r), ErrorCode::CurrentPasswordWrong);
    let r = f.set_pw("not it at all", PW2, T + 1);
    assert_eq!(code(&r), ErrorCode::CurrentPasswordWrong);
    assert_eq!(arg(&r, "attempts_left"), "3");
    // A weak new password is refused before the current one is checked,
    // and does not count as a wrong attempt.
    let r = f.set_pw("not it at all", "password1234", T + 1);
    assert_eq!(code(&r), ErrorCode::PasswordRejected);
    ok(&f.set_pw(PW, PW2, T + 2));
    assert_eq!(f.settings(T + 2).password_set_at_s, T + 2);
    assert_eq!(
        code(&f.set_pw(PW, PW, T + 3)),
        ErrorCode::CurrentPasswordWrong
    );
    ok(&f.set_pw(PW2, PW, T + 3));
}

#[test]
fn five_wrong_passwords_lock_the_settings_across_restarts() {
    let mut f = Fixture::new();
    ok(&f.set_pw("", PW, T));
    for left in (1..MAX_FAILURES).rev() {
        let r = f.begin("wrong password here", T);
        assert_eq!(code(&r), ErrorCode::CurrentPasswordWrong);
        assert_eq!(arg(&r, "attempts_left"), left.to_string());
    }
    let r = f.begin("wrong password here", T);
    assert_eq!(code(&r), ErrorCode::SettingsLocked);
    assert_eq!(r.as_ref().unwrap_err().retry_after_s, 900);

    // Locked: even the right password is not checked.
    f.reopen();
    let a = f.settings(T + 60);
    assert!(a.settings_locked);
    assert_eq!(a.settings_locked_until_s, T + LOCK_S);
    let r = f.set_pw(PW, PW2, T + 60);
    assert_eq!(code(&r), ErrorCode::SettingsLocked);
    assert_eq!(arg(&r, "retry_after_s"), (LOCK_S - 60).to_string());
    // Reading is still allowed; an elevated reset is not.
    assert_eq!(
        code(&f.s.handle(
            Body::SetPassword(SetPassword {
                current_password: String::new(),
                new_password: PW2.into(),
            }),
            true,
            T + 60
        )),
        ErrorCode::SettingsLocked
    );

    // After the lock the count starts again.
    let later = T + LOCK_S;
    assert!(!f.settings(later).settings_locked);
    let r = f.begin("wrong password here", later);
    assert_eq!(arg(&r, "attempts_left"), "4");
    assert!(matches!(f.begin(PW, later), Ok(Body::TotpPending(_))));
    // A right password resets the count.
    let r = f.begin("wrong password here", later);
    assert_eq!(arg(&r, "attempts_left"), "4");
}

#[test]
fn an_elevated_client_may_reset_a_forgotten_password() {
    let f = Fixture::new();
    ok(&f.set_pw("", PW, T));
    let reset = |current: &str| {
        f.s.handle(
            Body::SetPassword(SetPassword {
                current_password: current.into(),
                new_password: PW2.into(),
            }),
            true,
            T + 1,
        )
    };
    ok(&reset(""));
    assert!(matches!(
        f.s.handle(Body::GetAuthSettings(GetAuthSettings {}), true, T),
        Ok(Body::AuthSettings(AuthSettings {
            client_elevated: true,
            ..
        }))
    ));
    // The rules still apply.
    let weak = f.s.handle(
        Body::SetPassword(SetPassword {
            current_password: String::new(),
            new_password: "password1234".into(),
        }),
        true,
        T + 2,
    );
    assert_eq!(code(&weak), ErrorCode::PasswordRejected);
    ok(&f.set_pw(PW2, PW, T + 3));
}

#[test]
fn totp_needs_a_password_and_a_confirming_code() {
    let f = Fixture::new();
    // No password yet: nothing to protect with TOTP.
    assert_eq!(code(&f.begin("", T)), ErrorCode::NotAllowed);
    ok(&f.set_pw("", PW, T));
    assert_eq!(
        code(&f.begin("wrong password here", T)),
        ErrorCode::CurrentPasswordWrong
    );

    let (id, good) = f.begin_ok(T);
    assert!(!f.settings(T).totp_enabled);
    let bad = if good == "000000" { "000001" } else { "000000" };
    assert_eq!(code(&f.confirm(&id, bad, T)), ErrorCode::TotpCodeWrong);
    assert_eq!(
        code(&f.confirm(&[0; 16], &good, T)),
        ErrorCode::TotpSetupExpired
    );
    let Ok(Body::RecoveryCodes(codes)) = f.confirm(&id, &good, T) else {
        panic!("TOTP not confirmed");
    };
    assert_eq!(codes.codes.len(), 10);
    let a = f.settings(T);
    assert!(a.totp_enabled);
    assert_eq!(a.recovery_codes_left, 10);
    // The pending secret is gone; the confirming code stays used.
    assert_eq!(code(&f.confirm(&id, &good, T)), ErrorCode::TotpSetupExpired);
    let secret = f.s.lock().pending.as_ref().map(|_| ());
    assert!(secret.is_none());
    let mut verifier = auth_store::StoredSecondFactor::load(f.store.clone())
        .unwrap()
        .unwrap();
    assert!(verifier.verify(&good, T).is_err(), "code reused");
}

#[test]
fn pending_totp_expires_and_gives_up_after_wrong_codes() {
    let f = Fixture::new();
    ok(&f.set_pw("", PW, T));
    let (id, good) = f.begin_ok(T);
    assert_eq!(
        code(&f.confirm(&id, &good, T + PENDING_S)),
        ErrorCode::TotpSetupExpired
    );

    let (id, good) = f.begin_ok(T);
    let bad = if good == "000000" { "000001" } else { "000000" };
    for _ in 1..MAX_CONFIRM_FAILURES {
        assert_eq!(code(&f.confirm(&id, bad, T)), ErrorCode::TotpCodeWrong);
    }
    assert_eq!(code(&f.confirm(&id, bad, T)), ErrorCode::TotpSetupExpired);
    assert_eq!(code(&f.confirm(&id, &good, T)), ErrorCode::TotpSetupExpired);

    // Cancel drops it, but only with the right ID.
    let (id, good) = f.begin_ok(T);
    ok(&f.call(
        Body::TotpCancel(TotpCancel {
            pending_id: vec![1],
        }),
        T,
    ));
    assert!(f.s.lock().pending.is_some());
    ok(&f.call(
        Body::TotpCancel(TotpCancel {
            pending_id: id.clone(),
        }),
        T,
    ));
    assert_eq!(code(&f.confirm(&id, &good, T)), ErrorCode::TotpSetupExpired);
    assert!(!f.settings(T).totp_enabled);
}

#[test]
fn recovery_codes_and_turning_totp_off_need_the_password() {
    let f = Fixture::new();
    ok(&f.set_pw("", PW, T));
    let regen = |pw: &str| {
        f.call(
            Body::RegenerateRecoveryCodes(RegenerateRecoveryCodes {
                current_password: pw.into(),
            }),
            T,
        )
    };
    // TOTP off: no codes to replace.
    assert_eq!(code(&regen(PW)), ErrorCode::NotAllowed);
    let (id, good) = f.begin_ok(T);
    let Ok(Body::RecoveryCodes(first)) = f.confirm(&id, &good, T) else {
        panic!();
    };
    assert_eq!(
        code(&regen("wrong password here")),
        ErrorCode::CurrentPasswordWrong
    );
    let Ok(Body::RecoveryCodes(second)) = regen(PW) else {
        panic!();
    };
    assert_eq!(second.codes.len(), 10);
    assert!(first.codes.iter().all(|c| !second.codes.contains(c)));
    // Old codes no longer work; new ones do.
    let mut verifier = auth_store::StoredSecondFactor::load(f.store.clone())
        .unwrap()
        .unwrap();
    assert!(verifier.verify(&first.codes[0], T).is_err());
    assert!(verifier.verify(&second.codes[0], T).is_ok());
    assert_eq!(f.settings(T).recovery_codes_left, 9);

    let disable = |pw: &str| {
        f.call(
            Body::TotpDisable(TotpDisable {
                current_password: pw.into(),
            }),
            T,
        )
    };
    assert_eq!(code(&disable("")), ErrorCode::CurrentPasswordWrong);
    ok(&disable(PW));
    assert!(!f.settings(T).totp_enabled);
}

#[test]
fn invite_codes_are_checked_and_handed_over() {
    let f = Fixture::new();
    let set = |c: &str| {
        f.call(
            Body::SetInviteCode(SetInviteCode {
                invite_code: c.into(),
            }),
            T,
        )
    };
    assert_eq!(code(&set("not a code")), ErrorCode::InviteInvalid);
    assert!(f.invite.invite_code().is_none());
    ok(&set("6666-7777-8888-9999"));
    assert_eq!(
        f.invite.invite_code(),
        InviteCode::parse("6666777788889999")
    );
}

#[test]
fn changes_are_announced() {
    let f = Fixture::new();
    let mut rx = f.s.subscribe();
    rx.mark_unchanged();
    let _ = f.settings(T);
    assert!(!rx.has_changed().unwrap(), "reading is not a change");
    let _ = f.set_pw("", "password1234", T);
    assert!(!rx.has_changed().unwrap(), "a refusal is not a change");
    ok(&f.set_pw("", PW, T));
    assert!(rx.has_changed().unwrap());
    rx.mark_unchanged();
    let _ = f.begin_ok(T);
    assert!(!rx.has_changed().unwrap(), "pending setup is not a change");
    for _ in 0..MAX_FAILURES {
        let _ = f.begin("wrong password here", T);
    }
    assert!(rx.has_changed().unwrap(), "the lock is a change");
}

#[test]
fn other_messages_are_refused() {
    let f = Fixture::new();
    let r = f.call(Body::GetStatus(rapport_protocol::v1::GetStatus {}), T);
    assert_eq!(code(&r), ErrorCode::UnexpectedMessage);
}

/// Collects everything logged while it is the default subscriber.
#[derive(Clone, Default)]
struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Self;
    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

/// Design §8: no password, TOTP secret, confirming code, recovery code or
/// invite code reaches the log or a reply's `Debug`.
#[test]
fn secrets_never_reach_the_log() {
    const WRONG: &str = "wrong password here";
    const INVITE: &str = "6666-7777-8888-9999";
    let logs = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(logs.clone())
        .finish();
    let mut secrets: Vec<String> = vec![PW.into(), PW2.into(), WRONG.into(), INVITE.into()];
    let mut replies = String::new();
    let mut audited = String::new();
    // With a single registered dispatcher, `tracing-core` rebuilds interest
    // and the max level from the *rebuilding thread's* default: another test
    // thread (no subscriber) could switch everything off while this one runs.
    // A second live dispatcher makes every rebuild consult the full list.
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let subscriber = tracing::Dispatch::new(subscriber);
    tracing::dispatcher::with_default(&subscriber, || {
        let f = Fixture::new();
        let mut log = |r: &Reply| replies.push_str(&format!("{r:?}\n"));
        log(&f.set_pw("", PW, T));
        log(&f.set_pw(WRONG, PW2, T));
        log(&f.set_pw(PW, PW2, T));
        let Ok(Body::TotpPending(p)) = f.begin(PW2, T) else {
            panic!("TOTP setup did not start");
        };
        let good = code_at(&f.s.lock().pending.as_ref().unwrap().secret, T);
        secrets.push(p.otpauth_uri.clone());
        let secret_b32 = p
            .otpauth_uri
            .split("secret=")
            .nth(1)
            .and_then(|s| s.split('&').next())
            .unwrap()
            .to_owned();
        secrets.push(secret_b32);
        secrets.push(good.clone());
        let id = p.pending_id.clone();
        log(&Ok(Body::TotpPending(p)));
        let confirmed = f.confirm(&id, &good, T);
        let Ok(Body::RecoveryCodes(first)) = &confirmed else {
            panic!("TOTP not confirmed");
        };
        secrets.extend(first.codes.iter().cloned());
        log(&confirmed);
        let regen = f.call(
            Body::RegenerateRecoveryCodes(RegenerateRecoveryCodes {
                current_password: PW2.into(),
            }),
            T,
        );
        let Ok(Body::RecoveryCodes(second)) = &regen else {
            panic!("no new recovery codes");
        };
        secrets.extend(second.codes.iter().cloned());
        log(&regen);
        log(&f.call(
            Body::SetInviteCode(SetInviteCode {
                invite_code: INVITE.into(),
            }),
            T,
        ));
        log(&f.call(
            Body::TotpDisable(TotpDisable {
                current_password: WRONG.into(),
            }),
            T,
        ));
        audited = format!("{:?}", f.audit.events());
    });
    assert!(audited.contains("InviteCodeSet"), "{audited}");
    let logged = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(logged.contains("settings:"), "nothing captured: {logged}");
    for s in &secrets {
        assert!(!logged.contains(s.as_str()), "logged a secret: {logged}");
        assert!(!replies.contains(s.as_str()), "secret in Debug: {replies}");
        assert!(!audited.contains(s.as_str()), "secret audited: {audited}");
    }
}

#[tokio::test]
async fn the_no_password_notice_is_due_once() {
    let mut f = Fixture::new();
    let open = |f: &Fixture| Arc::new(Fixture::open(&f.store, &f.key, &f.ids, &f.invite, &f.file));
    assert!(open(&f).no_password_notice_due().await);
    // Remembered across restarts.
    assert!(!open(&f).no_password_notice_due().await);

    // Never with a password set.
    std::fs::remove_file(&f.file).unwrap();
    f.reopen();
    ok(&f.set_pw("", PW, T));
    assert!(!open(&f).no_password_notice_due().await);
}

/// Audit design §2.1: every change is recorded, without its secrets.
#[test]
fn changes_are_recorded() {
    use rapport_protocol::audit::{Event, PasswordHow};
    let f = Fixture::new();
    ok(&f.set_pw("", PW, T));
    ok(&f.set_pw(PW, PW2, T));
    ok(&f.s.handle(
        Body::SetPassword(SetPassword {
            current_password: String::new(),
            new_password: PW.into(),
        }),
        true,
        T,
    ));
    let (id, good) = f.begin_ok(T);
    assert!(matches!(
        f.confirm(&id, &good, T),
        Ok(Body::RecoveryCodes(_))
    ));
    assert!(matches!(
        f.call(
            Body::RegenerateRecoveryCodes(RegenerateRecoveryCodes {
                current_password: PW.into(),
            }),
            T,
        ),
        Ok(Body::RecoveryCodes(_))
    ));
    ok(&f.call(
        Body::TotpDisable(TotpDisable {
            current_password: PW.into(),
        }),
        T,
    ));
    ok(&f.call(
        Body::SetInviteCode(SetInviteCode {
            invite_code: "6666-7777-8888-9999".into(),
        }),
        T,
    ));
    for _ in 0..MAX_FAILURES {
        let _ = f.set_pw("wrong password here", PW2, T);
    }
    assert_eq!(
        f.audit.events(),
        vec![
            Event::PasswordSet {
                how: PasswordHow::First
            },
            Event::PasswordSet {
                how: PasswordHow::Change
            },
            Event::PasswordSet {
                how: PasswordHow::ElevatedReset
            },
            Event::TotpEnabled {},
            Event::RecoveryCodesRegenerated { count: 10 },
            Event::TotpDisabled {},
            Event::InviteCodeSet {},
            Event::SettingsLocked { duration_s: LOCK_S },
        ]
    );
}

/// `GetAuditLog` reads the log and is not a change (audit design §5.2).
#[test]
fn the_audit_log_is_read_here() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(crate::audit::AuditLog::open(
        &dir.path().join("audit"),
        &dir.path().join("audit-head.toml"),
        rapport_protocol::audit::Retention::DEFAULT,
        "test",
    ));
    let f = Fixture::new();
    let s = Fixture::open(&f.store, &f.key, &f.ids, &f.invite, &f.file).with_audit(log);
    ok(&s.handle(
        Body::SetPassword(SetPassword {
            current_password: String::new(),
            new_password: PW.into(),
        }),
        false,
        T,
    ));
    let watch = s.subscribe();
    let r = s.handle(
        Body::GetAuditLog(rapport_protocol::v1::GetAuditLog {
            before_seq: 0,
            limit: 10,
        }),
        false,
        T,
    );
    let Ok(Body::AuditLogPage(page)) = r else {
        panic!("{r:?}");
    };
    // agent_started, password_set: newest first.
    assert_eq!(page.lines.len(), 2);
    let newest = rapport_protocol::audit::Record::parse(&page.lines[0]).unwrap();
    assert!(matches!(
        newest.event,
        rapport_protocol::audit::Event::PasswordSet { .. }
    ));
    assert!(!String::from_utf8_lossy(&page.lines[0]).contains(PW));
    assert!(!watch.has_changed().unwrap());
}
