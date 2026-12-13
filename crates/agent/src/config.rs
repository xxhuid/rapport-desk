//! `agent.toml`: user-editable settings, no secrets
//! (`docs/stage2-agent-design.md` §4.1, §5.1).

use std::fmt;
use std::path::Path;

use rapport_protocol::invite::InviteCode;
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::signal::url::{self, Endpoint};

/// Written when no configuration exists yet, so the owner has a file to edit.
const TEMPLATE: &str = r#"# Rapport agent settings.
#
# Signaling server addresses, tried in order. Only wss:// is accepted, except
# ws:// to this computer (127.0.0.1, ::1, localhost) for development.
signal_urls = []

# Start the agent when this user signs in.
autostart = true

# Invite code for this computer's first registration, from the signaling
# server's administrator (only needed once). Removed from this file
# automatically after it has been used.
# invite_code = "XXXX-XXXX-XXXX-XXXX"

# How long the audit log (data directory, audit\) is kept: whichever limit
# is reached first. At least 30 days and 10 MB.
# [audit]
# keep_days = 180
# max_mb = 50

# Trusted devices unused this many days are removed (7 to 365).
# [trust]
# expire_days = 90
"#;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    #[serde(default)]
    pub signal_urls: Vec<String>,
    #[serde(default = "default_true")]
    pub autostart: bool,
    /// ADR 0004; read when registering ([`Self::read_invite_code`]).
    #[serde(default, skip_serializing)]
    pub invite_code: Option<InviteField>,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub trust: TrustConfig,
}

/// `[trust]`: trusted devices (`docs/stage2-trusted-devices-design.md`
/// §3.5). Out of range values are moved to the nearest bound.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustConfig {
    pub expire_days: Option<u32>,
}

impl TrustConfig {
    pub fn expire_days(&self) -> u32 {
        use crate::controllers::{DEFAULT_EXPIRE_DAYS, MAX_EXPIRE_DAYS, MIN_EXPIRE_DAYS};
        let wanted = self.expire_days.unwrap_or(DEFAULT_EXPIRE_DAYS);
        let d = wanted.clamp(MIN_EXPIRE_DAYS, MAX_EXPIRE_DAYS);
        if d != wanted {
            tracing::warn!(
                "agent.toml [trust]: using expire_days = {d} (allowed {MIN_EXPIRE_DAYS}..={MAX_EXPIRE_DAYS})"
            );
        }
        d
    }
}

/// `[audit]`: retention (audit design §3.4). Out of range values are
/// moved to the nearest bound.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    pub keep_days: Option<u32>,
    pub max_mb: Option<u32>,
}

impl AuditConfig {
    pub fn retention(&self) -> rapport_protocol::audit::Retention {
        let d = rapport_protocol::audit::Retention::DEFAULT;
        let wanted = rapport_protocol::audit::Retention {
            keep_days: self.keep_days.unwrap_or(d.keep_days),
            max_mb: self.max_mb.unwrap_or(d.max_mb),
        };
        let r = wanted.clamped();
        if r != wanted {
            tracing::warn!(
                "agent.toml [audit]: using {} days / {} MB (allowed {}..={} days, {}..={} MB)",
                r.keep_days,
                r.max_mb,
                rapport_protocol::audit::Retention::MIN.keep_days,
                rapport_protocol::audit::Retention::MAX.keep_days,
                rapport_protocol::audit::Retention::MIN.max_mb,
                rapport_protocol::audit::Retention::MAX.max_mb,
            );
        }
        r
    }
}

/// `invite_code` as written in the file: a secret, never printed. Kept as
/// text so a mistyped code does not stop the agent from starting.
#[derive(Clone, PartialEq, Eq)]
pub struct InviteField(Zeroizing<String>);

impl<'de> Deserialize<'de> for InviteField {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self(Zeroizing::new(String::deserialize(d)?)))
    }
}

impl fmt::Debug for InviteField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("invalid configuration {path}: {message}")]
    Invalid { path: String, message: String },
}

impl AgentConfig {
    /// Loads the configuration, creating the template if the file is missing.
    pub fn load_or_create(path: &Path) -> Result<Self, ConfigError> {
        let shown = path.display().to_string();
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(dir) = path.parent() {
                    std::fs::create_dir_all(dir).map_err(|source| ConfigError::Io {
                        path: shown.clone(),
                        source,
                    })?;
                }
                std::fs::write(path, TEMPLATE).map_err(|source| ConfigError::Io {
                    path: shown.clone(),
                    source,
                })?;
                TEMPLATE.to_owned()
            }
            Err(source) => {
                return Err(ConfigError::Io {
                    path: shown,
                    source,
                });
            }
        };
        let text = Zeroizing::new(text);
        match Self::parse_lenient(&text) {
            Ok((cfg, None)) => Ok(cfg),
            Ok((cfg, Some(message))) => {
                tracing::warn!("{shown}: ignoring the invite_code line: {message}");
                Ok(cfg)
            }
            Err(message) => Err(ConfigError::Invalid {
                path: shown,
                message,
            }),
        }
    }

    /// As [`Self::parse`], but a broken `invite_code` line (say, the code
    /// without quotes) does not make the whole file unusable: an already
    /// registered agent must not stay offline, and the tray must still
    /// work. The file is then read without that line, and the error comes
    /// back as a warning. Registering reports it too (`read_invite_code`).
    fn parse_lenient(text: &str) -> Result<(Self, Option<String>), String> {
        match Self::parse(text) {
            Ok(cfg) => Ok((cfg, None)),
            Err(message) => match Self::parse(&without_invite_code(text, None)) {
                Ok(cfg) => Ok((cfg, Some(message))),
                Err(_) => Err(message),
            },
        }
    }

    /// Parses `agent.toml`. Errors give the position and the reason only,
    /// never the offending text: it may be an invite code (ADR 0004).
    pub fn parse(text: &str) -> Result<Self, String> {
        let cfg: Self = toml::from_str(text).map_err(|e| describe(text, &e))?;
        cfg.endpoints()?;
        Ok(cfg)
    }

    /// Turns autostart on or off in the file (the tray's menu item). Only the
    /// `autostart` line changes; comments and other settings stay.
    // Only the Windows tray has the menu item yet.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn set_autostart(path: &Path, on: bool) -> Result<(), ConfigError> {
        let shown = path.display().to_string();
        let text =
            Zeroizing::new(
                std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
                    path: shown.clone(),
                    source,
                })?,
            );
        let new = Zeroizing::new(with_autostart(&text, on));
        Self::parse_lenient(&new).map_err(|message| ConfigError::Invalid {
            path: shown.clone(),
            message,
        })?;
        write(path, &shown, new.as_bytes())
    }

    /// The invite code in the file at `path`: `Ok(None)` if there is none
    /// (or it is empty), `Err` if the file cannot be read or the code is
    /// malformed.
    pub fn read_invite_code(path: &Path) -> Result<Option<InviteCode>, String> {
        let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| e.to_string())?);
        let cfg = Self::parse(&text)?;
        match cfg.invite_code {
            None => Ok(None),
            Some(InviteField(raw)) if raw.trim().is_empty() => Ok(None),
            Some(InviteField(raw)) => InviteCode::parse(&raw)
                .map(Some)
                .ok_or_else(|| "invite_code is not a valid invite code".to_owned()),
        }
    }

    /// Removes the `invite_code` line holding `used` once that code has
    /// been used; a different code written meanwhile, comments and other
    /// settings stay.
    pub fn clear_invite_code(path: &Path, used: &InviteCode) -> Result<(), ConfigError> {
        let shown = path.display().to_string();
        let text =
            Zeroizing::new(
                std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
                    path: shown.clone(),
                    source,
                })?,
            );
        let new = without_invite_code(&text, Some(used));
        if new.as_str() == text.as_str() {
            return Ok(());
        }
        Self::parse_lenient(&new).map_err(|message| ConfigError::Invalid {
            path: shown.clone(),
            message,
        })?;
        write(path, &shown, new.as_bytes())
    }

    /// The signaling addresses, validated.
    pub fn endpoints(&self) -> Result<Vec<Endpoint>, String> {
        self.signal_urls
            .iter()
            .enumerate()
            // By position, not text: a pasted invite code must not reach the
            // log through here either.
            .map(|(i, u)| url::parse(u).map_err(|e| format!("signal_urls entry {}: {e}", i + 1)))
            .collect()
    }
}

/// "line N, column M: reason", without the source text.
fn describe(text: &str, e: &toml::de::Error) -> String {
    match e.span() {
        Some(span) => {
            let before = text.get(..span.start).unwrap_or(text);
            let line = before.matches('\n').count() + 1;
            let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
            format!("line {line}, column {column}: {}", redact(e.message()))
        }
        None => redact(e.message()),
    }
}

/// `message` with everything between quotes or backticks replaced by `…`:
/// TOML errors quote values ("invalid type: string \"…\"") and unknown
/// keys, and an invite code pasted in the wrong place could be either.
fn redact(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut open: Option<char> = None;
    for c in message.chars() {
        match open {
            Some(q) if c == q => {
                out.push('…');
                out.push(c);
                open = None;
            }
            Some(_) => {}
            None => {
                out.push(c);
                if c == '"' || c == '`' {
                    open = Some(c);
                }
            }
        }
    }
    if open.is_some() {
        out.push('…');
    }
    out
}

/// Replaces the file in one step (temporary file, then rename), so a crash
/// cannot leave it cut short.
fn write(path: &Path, shown: &str, data: &[u8]) -> Result<(), ConfigError> {
    rapport_keystore::write_atomic(path, data).map_err(|e| ConfigError::Io {
        path: shown.to_owned(),
        source: match e {
            rapport_keystore::KeystoreError::Io(io) => io,
            other => std::io::Error::other(other.to_string()),
        },
    })
}

/// `text` without its `invite_code` lines: all of them, or with `only`
/// just those holding that code.
fn without_invite_code(text: &str, only: Option<&InviteCode>) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(text.len()));
    for l in text.lines() {
        let value = l
            .trim_start()
            .strip_prefix("invite_code")
            .and_then(|rest| rest.trim_start().strip_prefix('='));
        let is_invite = match (value, only) {
            (None, _) => false,
            (Some(_), None) => true,
            (Some(v), Some(code)) => quoted(v).and_then(InviteCode::parse).as_ref() == Some(code),
        };
        if !is_invite {
            out.push_str(l);
            out.push('\n');
        }
    }
    out
}

/// The contents of the first quoted string in `v` (`"..."` or `'...'`).
fn quoted(v: &str) -> Option<&str> {
    let v = v.trim_start();
    let q = v.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    let rest = &v[1..];
    rest.find(q).map(|end| &rest[..end])
}

#[cfg_attr(not(windows), allow(dead_code))]
fn with_autostart(text: &str, on: bool) -> String {
    let line = format!("autostart = {on}");
    let mut found = false;
    let mut out: Vec<String> = text
        .lines()
        .map(|l| {
            if l.trim_start().starts_with("autostart") && l.contains('=') {
                found = true;
                line.clone()
            } else {
                l.to_owned()
            }
        })
        .collect();
    if !found {
        out.push(line);
    }
    let mut s = out.join("\n");
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autostart_line_is_rewritten_in_place() {
        let t = with_autostart(TEMPLATE, false);
        assert!(!AgentConfig::parse(&t).unwrap().autostart);
        assert!(t.contains("# Start the agent when this user signs in."));
        let t = with_autostart(&t, true);
        assert!(AgentConfig::parse(&t).unwrap().autostart);
        let t = with_autostart("signal_urls = []\n", false);
        assert!(!AgentConfig::parse(&t).unwrap().autostart);
    }

    #[test]
    fn template_parses_and_is_created() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent").join("agent.toml");
        let cfg = AgentConfig::load_or_create(&path).unwrap();
        assert!(cfg.signal_urls.is_empty());
        assert!(cfg.autostart);
        assert!(path.exists());
        // Loading again reads the file instead of overwriting it.
        std::fs::write(&path, "signal_urls = [\"wss://s.example/v1/ws\"]\n").unwrap();
        let cfg = AgentConfig::load_or_create(&path).unwrap();
        assert_eq!(cfg.signal_urls.len(), 1);
    }

    #[test]
    fn invite_code_is_read_and_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        AgentConfig::load_or_create(&path).unwrap();
        // The template only mentions it in a comment.
        assert_eq!(AgentConfig::read_invite_code(&path).unwrap(), None);

        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            format!("{text}invite_code = \"abcd-efgh-2345-6789\"\n"),
        )
        .unwrap();
        let code = AgentConfig::read_invite_code(&path).unwrap().unwrap();
        assert_eq!(code.as_str(), "ABCDEFGH23456789");
        let cfg = AgentConfig::load_or_create(&path).unwrap();
        assert!(!format!("{cfg:?}").contains("abcd"));

        AgentConfig::clear_invite_code(&path, &code).unwrap();
        let after = std::fs::read_to_string(&path).unwrap();
        assert!(!after.contains("abcd"));
        assert!(after.contains("# invite_code = \"XXXX"));
        assert!(after.contains("autostart = true"));
        assert_eq!(AgentConfig::read_invite_code(&path).unwrap(), None);
        // Nothing to clear: the file is left alone.
        AgentConfig::clear_invite_code(&path, &code).unwrap();
        // A different code written meanwhile is kept.
        std::fs::write(&path, "invite_code = 'ZZZZ-YYYY-XXXX-WWWW' # new\n").unwrap();
        AgentConfig::clear_invite_code(&path, &code).unwrap();
        assert!(std::fs::read_to_string(&path).unwrap().contains("ZZZZ"));
        let other = InviteCode::parse("ZZZZYYYYXXXXWWWW").unwrap();
        AgentConfig::clear_invite_code(&path, &other).unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap().contains("ZZZZ"));
        assert!(!dir.path().join("agent.toml.tmp").exists());
    }

    #[test]
    fn a_broken_invite_line_is_not_logged_and_does_not_stop_the_agent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        // The most natural mistake: no quotes.
        std::fs::write(
            &path,
            "autostart = false\ninvite_code = ABCD-EFGH-2345-6789\n",
        )
        .unwrap();
        let err = AgentConfig::read_invite_code(&path).unwrap_err();
        assert!(!err.contains("ABCD"), "{err}");
        assert!(err.starts_with("line 2, column 15:"), "{err}");
        // Starts anyway, with the other settings.
        let cfg = AgentConfig::load_or_create(&path).unwrap();
        assert!(!cfg.autostart);
        assert!(cfg.invite_code.is_none());
        // A file broken elsewhere still fails, without quoting it either.
        std::fs::write(&path, "autostart = ABCD-EFGH\n").unwrap();
        let err = AgentConfig::load_or_create(&path).unwrap_err().to_string();
        assert!(!err.contains("ABCD"), "{err}");
        // A code pasted as the value or the name of another setting.
        for text in [
            "autostart = \"ABCD-EFGH-2345-6789\"\n",
            "signal_urls = \"ABCD-EFGH-2345-6789\"\n",
            "ABCD-EFGH-2345-6789 = 1\n",
            "signal_urls = [\"ABCD-EFGH-2345-6789\"]\n",
        ] {
            std::fs::write(&path, text).unwrap();
            let err = AgentConfig::load_or_create(&path).unwrap_err().to_string();
            assert!(!err.contains("ABCD"), "{text}: {err}");
            assert!(err.contains("line 1") || err.contains("entry 1"), "{err}");
        }
    }

    #[test]
    fn redact_hides_quoted_text() {
        assert_eq!(
            redact("invalid type: string \"SECRET\", expected a boolean"),
            "invalid type: string \"…\", expected a boolean"
        );
        assert_eq!(redact("unknown field `SECRET`"), "unknown field `…`");
        assert_eq!(redact("cut \"SECR"), "cut \"…");
        assert_eq!(redact("no quotes"), "no quotes");
    }

    #[test]
    fn autostart_can_be_switched_despite_a_broken_invite_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        std::fs::write(
            &path,
            "autostart = true\ninvite_code = ABCD-EFGH-2345-6789\n",
        )
        .unwrap();
        AgentConfig::set_autostart(&path, false).unwrap();
        let after = std::fs::read_to_string(&path).unwrap();
        assert!(after.contains("autostart = false"));
        // The broken line is left for the owner to fix.
        assert!(after.contains("invite_code = ABCD"));
    }

    #[test]
    fn malformed_or_empty_invite_codes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        std::fs::write(&path, "invite_code = \"ABC\"\n").unwrap();
        // The agent still starts; only registering reports the problem.
        assert!(AgentConfig::load_or_create(&path).is_ok());
        assert!(AgentConfig::read_invite_code(&path).is_err());
        std::fs::write(&path, "invite_code = \" \"\n").unwrap();
        assert_eq!(AgentConfig::read_invite_code(&path).unwrap(), None);
        assert_eq!(
            without_invite_code("a = 1\n  invite_code= \"x\"\ninvite_codes = 2\n", None).as_str(),
            "a = 1\ninvite_codes = 2\n"
        );
    }

    #[test]
    fn rejects_bad_urls_and_unknown_keys() {
        assert!(AgentConfig::parse("signal_urls = [\"ws://example.com/v1/ws\"]").is_err());
        assert!(AgentConfig::parse("signal_urls = [\"https://example.com\"]").is_err());
        assert!(AgentConfig::parse("signal_url = []").is_err());
        assert!(AgentConfig::parse("signal_urls = [\"ws://127.0.0.1:9/v1/ws\"]").is_ok());
    }
}
