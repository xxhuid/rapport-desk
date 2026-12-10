//! Administrator commands, run on the server against the same database
//! (ADR 0004 part 1):
//!
//! ```text
//! rapport-signal-server <config.toml> invite create [--uses N] [--days D] [--note TEXT]
//! rapport-signal-server <config.toml> invite list
//! rapport-signal-server <config.toml> invite cancel <hash-prefix>
//! rapport-signal-server <config.toml> allow-key <device-pk-hex> [--device-id ID] [--note TEXT]
//! rapport-signal-server <config.toml> allow-key --list
//! rapport-signal-server <config.toml> allow-key --remove <device-pk-hex>
//! rapport-signal-server <config.toml> audit
//! ```
//!
//! Every change (create, cancel, allow, remove) is recorded in the
//! database with the operating-system user who ran it; `audit` lists them.
//!
//! An invite code is printed once, when created, and stored only as a
//! hash; afterwards it is named by the first 8 hex digits of that hash.
//! Output is for the operator, in English like the server logs.

use std::io::Write;

use rapport_protocol::device_id::DeviceId;

use crate::invite;
use crate::store::{InviteStatus, NewInvite, SqliteStore, StoreError};

pub const USAGE: &str = "\
usage:
  rapport-signal-server <config.toml>                       run the server
  rapport-signal-server <config.toml> invite create [--uses N] [--days D] [--note TEXT]
  rapport-signal-server <config.toml> invite list
  rapport-signal-server <config.toml> invite cancel <hash-prefix>
  rapport-signal-server <config.toml> allow-key <device-pk-hex> [--device-id ID] [--note TEXT]
  rapport-signal-server <config.toml> allow-key --list
  rapport-signal-server <config.toml> allow-key --remove <device-pk-hex>
  rapport-signal-server <config.toml> audit";

/// ADR 0004 defaults: one use, valid for 7 days.
const DEFAULT_USES: u32 = 1;
const DEFAULT_DAYS: u64 = 7;
const MAX_USES: u32 = 1000;
const MAX_DAYS: u64 = 365;
const MAX_NOTE_CHARS: usize = 200;

type Res = Result<(), String>;

/// Who ran the command, for the audit record: the operating-system user.
pub fn os_user() -> String {
    let name = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_default();
    let name: String = name.chars().filter(|c| !c.is_control()).take(64).collect();
    if name.is_empty() {
        "unknown".into()
    } else {
        name
    }
}

/// Runs one command; `args` follow the configuration file. `actor` is
/// recorded with every change.
pub fn run(
    store: &SqliteStore,
    args: &[String],
    now_s: u64,
    actor: &str,
    out: &mut dyn Write,
) -> Res {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let audit = |action: &str, detail: &str| {
        store
            .record_admin(actor, action, detail, now_s)
            .map_err(text)
    };
    match args.as_slice() {
        ["invite", "create", rest @ ..] => {
            let detail = create(store, rest, now_s, out)?;
            audit("invite create", &detail)
        }
        ["invite", "list"] => list(store, now_s, out),
        ["invite", "cancel", prefix] => {
            let p = store.cancel_invite(prefix, now_s).map_err(text)?;
            audit("invite cancel", &format!("invite {p}"))?;
            say(
                out,
                &format!("cancelled invite {p}; devices it registered stay registered"),
            )
        }
        ["allow-key", "--list"] => list_keys(store, out),
        ["allow-key", "--remove", pk] => {
            if store.disallow_key(&public_key(pk)?).map_err(text)? {
                audit(
                    "allow-key remove",
                    &format!("key {}", pk.to_ascii_lowercase()),
                )?;
                say(out, "removed")
            } else {
                Err("that key is not in the list".into())
            }
        }
        ["allow-key", pk, rest @ ..] if !pk.starts_with("--") => {
            let detail = allow(store, pk, rest, now_s, out)?;
            audit("allow-key", &detail)
        }
        ["audit"] => list_audit(store, out),
        _ => Err(USAGE.into()),
    }
}

fn list_audit(store: &SqliteStore, out: &mut dyn Write) -> Res {
    let events = store.admin_events().map_err(text)?;
    if events.is_empty() {
        return say(out, "no admin actions recorded");
    }
    for e in events {
        say(
            out,
            &format!("{}  {}  {}  {}", utc(e.at_s), e.actor, e.action, e.detail),
        )?;
    }
    Ok(())
}

fn text(e: StoreError) -> String {
    e.to_string()
}

fn say(out: &mut dyn Write, s: &str) -> Res {
    writeln!(out, "{s}").map_err(|e| e.to_string())
}

/// `--name value` pairs.
fn flags<'a>(rest: &[&'a str], known: &[&str]) -> Result<Vec<(&'a str, &'a str)>, String> {
    let mut out = Vec::new();
    let mut it = rest.iter();
    while let Some(name) = it.next() {
        if !known.contains(name) {
            return Err(format!("unknown argument {name}\n{USAGE}"));
        }
        if out.iter().any(|(n, _)| n == name) {
            return Err(format!("{name} given twice"));
        }
        let value = it.next().ok_or_else(|| format!("{name} needs a value"))?;
        out.push((*name, *value));
    }
    Ok(out)
}

fn note(value: &str) -> Result<String, String> {
    if value.chars().count() > MAX_NOTE_CHARS || value.chars().any(char::is_control) {
        return Err(format!(
            "--note: at most {MAX_NOTE_CHARS} characters, no control characters"
        ));
    }
    Ok(value.to_owned())
}

/// Returns the audit detail (no secret: the hash prefix names the invite).
fn create(
    store: &SqliteStore,
    rest: &[&str],
    now_s: u64,
    out: &mut dyn Write,
) -> Result<String, String> {
    let mut uses = DEFAULT_USES;
    let mut days = DEFAULT_DAYS;
    let mut text_note = String::new();
    for (name, value) in flags(rest, &["--uses", "--days", "--note"])? {
        match name {
            "--uses" => {
                uses = value
                    .parse()
                    .ok()
                    .filter(|n| (1..=MAX_USES).contains(n))
                    .ok_or_else(|| format!("--uses: a number from 1 to {MAX_USES}"))?;
            }
            "--days" => {
                days = value
                    .parse()
                    .ok()
                    .filter(|n| (1..=MAX_DAYS).contains(n))
                    .ok_or_else(|| format!("--days: a number from 1 to {MAX_DAYS}"))?;
            }
            _ => text_note = note(value)?,
        }
    }
    let code = invite::generate().map_err(|e| format!("random number generator: {e}"))?;
    let hash = invite::hash(&code);
    let expires_at_s = now_s + days * 86_400;
    store
        .create_invite(
            &NewInvite {
                hash,
                uses,
                expires_at_s,
                note: text_note,
            },
            now_s,
        )
        .map_err(text)?;
    let id = crate::store::hash_prefix(&hash);
    say(
        out,
        &format!(
            "invite code: {}\n\
             uses: {uses}, expires {} (UTC), id {id}\n\
             This is the only time the code is shown; the server keeps only its hash.",
            code.display().as_str(),
            utc(expires_at_s),
        ),
    )?;
    Ok(format!(
        "invite {id}, uses {uses}, expires {}",
        utc(expires_at_s)
    ))
}

fn status_name(s: InviteStatus) -> &'static str {
    match s {
        InviteStatus::Usable => "usable",
        InviteStatus::UsedUp => "used up",
        InviteStatus::Expired => "expired",
        InviteStatus::Cancelled => "cancelled",
    }
}

fn list(store: &SqliteStore, now_s: u64, out: &mut dyn Write) -> Res {
    let invites = store.invites().map_err(text)?;
    if invites.is_empty() {
        return say(out, "no invites");
    }
    for inv in invites {
        let by = inv
            .created_by
            .map_or_else(|| "admin".to_owned(), |id| format!("inviter #{id}"));
        say(
            out,
            &format!(
                "{}  {:<9}  {}/{} left  created {} by {by}  expires {}{}",
                inv.hash_prefix,
                status_name(inv.status(now_s)),
                inv.uses_left,
                inv.uses_total,
                utc(inv.created_at_s),
                utc(inv.expires_at_s),
                if inv.note.is_empty() {
                    String::new()
                } else {
                    format!("  \"{}\"", inv.note)
                },
            ),
        )?;
        if let Some(at) = inv.cancelled_at_s {
            say(out, &format!("    cancelled {}", utc(at)))?;
        }
        for (device, at) in &inv.used_by {
            say(out, &format!("    registered {device} at {}", utc(*at)))?;
        }
    }
    Ok(())
}

fn public_key(hex: &str) -> Result<[u8; 32], String> {
    let bad = || "the device public key is 64 hex digits (device_pk in the agent's state.toml)";
    if hex.len() != 64 {
        return Err(bad().into());
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(2 * i..2 * i + 2).ok_or_else(bad)?, 16)
            .map_err(|_| bad())?;
    }
    Ok(out)
}

/// Returns the audit detail.
fn allow(
    store: &SqliteStore,
    pk: &str,
    rest: &[&str],
    now_s: u64,
    out: &mut dyn Write,
) -> Result<String, String> {
    let key = public_key(pk)?;
    let mut device_id = None;
    let mut text_note = String::new();
    for (name, value) in flags(rest, &["--device-id", "--note"])? {
        if name == "--device-id" {
            let id = DeviceId::parse(value).map_err(|e| format!("--device-id: {e}"))?;
            device_id = Some(id.as_str().to_owned());
        } else {
            text_note = note(value)?;
        }
    }
    store
        .allow_key(&key, device_id.as_deref(), &text_note, now_s)
        .map_err(text)?;
    say(
        out,
        "allowed: this key can register once without an invite code",
    )?;
    Ok(format!(
        "key {}, device ID {}",
        pk.to_ascii_lowercase(),
        device_id.as_deref().unwrap_or("-")
    ))
}

fn list_keys(store: &SqliteStore, out: &mut dyn Write) -> Res {
    let keys = store.allowed_keys().map_err(text)?;
    if keys.is_empty() {
        return say(out, "no allowed keys");
    }
    for k in keys {
        let hex: String = k.public_key.iter().map(|b| format!("{b:02x}")).collect();
        say(
            out,
            &format!(
                "{hex}  id {}  added {}{}",
                k.device_id.as_deref().unwrap_or("-"),
                utc(k.added_at_s),
                if k.note.is_empty() {
                    String::new()
                } else {
                    format!("  \"{}\"", k.note)
                },
            ),
        )?;
    }
    Ok(())
}

/// `YYYY-MM-DD HH:MM` in UTC.
fn utc(t_s: u64) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use rapport_protocol::invite::InviteCode;

    use crate::config::RegistrationMode;
    use crate::store::{Registration, Store};

    fn cmd(store: &SqliteStore, line: &str, now_s: u64) -> Result<String, String> {
        let args: Vec<String> = line.split(' ').map(str::to_owned).collect();
        let mut out = Vec::new();
        run(store, &args, now_s, "tester", &mut out)?;
        Ok(String::from_utf8(out).expect("utf-8"))
    }

    fn code_in(output: &str) -> InviteCode {
        let line = output
            .lines()
            .find_map(|l| l.strip_prefix("invite code: "))
            .expect("code printed");
        InviteCode::parse(line).expect("valid code")
    }

    #[test]
    fn formats_utc() {
        assert_eq!(utc(0), "1970-01-01 00:00");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00");
        assert_eq!(utc(1_796_774_400 + 3_661), "2026-12-09 01:01");
    }

    #[test]
    fn created_code_registers_one_device_and_is_listed() {
        let s = SqliteStore::in_memory().expect("db");
        let out = cmd(&s, "invite create --note office", 1_000).expect("create");
        let code = code_in(&out);
        let admission = invite::admission(RegistrationMode::Invite, code.as_str());
        let mut next = || Some("11111111116".to_owned());
        let reg = s
            .register(&[1; 32], &admission, 2_000, &mut next)
            .expect("registered");
        assert!(matches!(reg, Registration::New { .. }));

        let listed = cmd(&s, "invite list", 3_000).expect("list");
        assert!(listed.contains("used up"), "{listed}");
        assert!(listed.contains("registered 11111111116"), "{listed}");
        assert!(listed.contains("\"office\""));
        // The code itself never appears again.
        assert!(!listed.contains(code.as_str()));
        assert!(!listed.contains(&code.display()[..9]));
    }

    #[test]
    fn create_validates_its_flags() {
        let s = SqliteStore::in_memory().expect("db");
        for bad in [
            "invite create --uses 0",
            "invite create --uses 1001",
            "invite create --days 0",
            "invite create --days x",
            "invite create --uses",
            "invite create --uses 2 --uses 3",
            "invite create --bogus 1",
        ] {
            assert!(cmd(&s, bad, 0).is_err(), "{bad}");
        }
        let out = cmd(&s, "invite create --uses 3 --days 30", 0).expect("create");
        assert!(out.contains("uses: 3"));
        assert!(out.contains("1970-01-31"));
        assert!(
            cmd(&s, "invite list", 0)
                .expect("list")
                .contains("3/3 left")
        );
    }

    #[test]
    fn cancel_by_prefix() {
        let s = SqliteStore::in_memory().expect("db");
        let out = cmd(&s, "invite create", 0).expect("create");
        let id = out
            .lines()
            .find_map(|l| l.rsplit("id ").next().filter(|_| l.starts_with("uses:")))
            .expect("id printed")
            .to_owned();
        assert!(cmd(&s, &format!("invite cancel {id}"), 1).is_ok());
        assert!(
            cmd(&s, "invite list", 1)
                .expect("list")
                .contains("cancelled")
        );
        assert!(cmd(&s, &format!("invite cancel {id}"), 2).is_err());
    }

    #[test]
    fn allow_key_commands() {
        let s = SqliteStore::in_memory().expect("db");
        let pk = "ab".repeat(32);
        assert!(cmd(&s, "allow-key abcd", 0).is_err());
        assert!(cmd(&s, &format!("allow-key {pk} --device-id 12345678901"), 0).is_err());
        cmd(
            &s,
            &format!("allow-key {pk} --device-id 12345678903 --note lab"),
            0,
        )
        .expect("allow");
        let listed = cmd(&s, "allow-key --list", 0).expect("list");
        assert!(listed.contains(&pk) && listed.contains("12345678903"));
        cmd(&s, &format!("allow-key --remove {pk}"), 0).expect("remove");
        assert!(cmd(&s, &format!("allow-key --remove {pk}"), 0).is_err());
        assert!(
            cmd(&s, "allow-key --list", 0)
                .expect("list")
                .contains("no allowed")
        );
    }

    #[test]
    fn changes_are_audited_without_the_code() {
        let s = SqliteStore::in_memory().expect("db");
        let out = cmd(&s, "invite create --uses 2", 0).expect("create");
        let code = code_in(&out);
        let id = crate::store::hash_prefix(&invite::hash(&code));
        cmd(&s, &format!("invite cancel {id}"), 1).expect("cancel");
        let pk = "cd".repeat(32);
        cmd(&s, &format!("allow-key {pk}"), 2).expect("allow");
        cmd(&s, &format!("allow-key --remove {pk}"), 3).expect("remove");
        // Reading changes nothing.
        cmd(&s, "invite list", 4).expect("list");
        let log = cmd(&s, "audit", 5).expect("audit");
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 4, "{log}");
        assert!(lines[0].contains("tester  invite create  invite ") && lines[0].contains(&id));
        assert!(lines[1].contains("invite cancel") && lines[1].contains(&id));
        assert!(lines[2].contains("allow-key  key cdcd"));
        assert!(lines[3].contains("allow-key remove"));
        assert!(!log.contains(code.as_str()) && !log.contains(&code.display()[..9]));
        // Failed commands are not recorded.
        assert!(cmd(&s, "invite cancel 00000000", 6).is_err());
        assert_eq!(cmd(&s, "audit", 7).expect("audit").lines().count(), 4);
    }

    #[test]
    fn unknown_commands_show_usage() {
        let s = SqliteStore::in_memory().expect("db");
        for bad in ["invite", "invite delete x", "allow-key", "devices"] {
            assert!(cmd(&s, bad, 0).expect_err(bad).contains("usage"), "{bad}");
        }
    }
}
