//! What the tray and the "being controlled" indicator show, and what they
//! can ask of the agent (`docs/stage2-agent-design.md` §8). Platform
//! independent: the texts are decided here and tested on every platform;
//! `ui::windows` only draws them.

use std::path::Path;

use rapport_crypto::SessionId;
use rapport_i18n::{Args, FluentValue, Localizer};
use rapport_protocol::device_id::DeviceId;

pub use crate::sessions::manager::TrustPrompt;
use crate::signal::OfflineReason;

/// The agent's state as the shell shows it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct View {
    pub status: ViewStatus,
    pub device_id: Option<String>,
    /// Active sessions: the controller's device ID for each.
    pub sessions: Vec<(SessionId, String)>,
    /// The latest notice and a counter, so each one is shown once.
    pub notice: Option<(u64, Notice)>,
    /// A session's connection broke and it waits to reconnect.
    pub recovering: bool,
    /// A controller asks to become a trusted device: the confirm window.
    pub trust_prompt: Option<TrustPrompt>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ViewStatus {
    #[default]
    Connecting,
    Online,
    Offline(OfflineReason),
}

/// Shown once as a balloon (design §8.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    ClockSkew {
        seconds: i64,
    },
    DeviceIdChanged {
        device_id: String,
    },
    Revoked,
    UpgradeRequired,
    /// `InviteRequired` or `InviteInvalid` (ADR 0004).
    Invite(OfflineReason),
    /// Another program holds the local IPC pipe's name (IPC design §2.2).
    PipeTaken,
    /// No connection password yet: nobody can control this computer
    /// (unattended design §2.1). Shown once.
    NoPassword,
    /// A controller got the password wrong too often (protocol §6.7).
    /// `None`: the server sent an ID that does not parse; it is not shown,
    /// so a compromised server cannot put its own text in the balloon.
    ControllerLocked {
        device_id: Option<String>,
        minutes: u32,
    },
    /// Too many failed logins on this device: trusted devices only.
    LoginsPaused {
        minutes: u32,
    },
    /// Too many wrong verification codes: the password is probably known.
    SecondFactorLocked,
    /// The audit log cannot be written: remote sessions are refused
    /// (audit design §3.2).
    AuditUnavailable,
    /// Self-join added a trusted device (trusted-devices design §3.3).
    TrustedDeviceSelfJoined {
        device_id: String,
    },
    /// Trusted devices unused too long were removed (§3.5).
    TrustedDevicesExpired {
        count: u32,
    },
    /// The controller list did not verify: no trusted devices, no allow
    /// list until it is reset (§3.2).
    ControllerListInvalid,
}

impl Notice {
    /// Clicking the balloon opens the client's remote access settings.
    pub fn opens_settings(&self) -> bool {
        matches!(
            self,
            Notice::NoPassword
                | Notice::Invite(_)
                | Notice::SecondFactorLocked
                | Notice::ControllerListInvalid
        )
    }
}

impl From<&crate::sessions::limits::Lockout> for Notice {
    fn from(l: &crate::sessions::limits::Lockout) -> Self {
        use crate::sessions::limits::LockoutKind;
        let minutes = l.retry_after_s.div_ceil(60).max(1);
        match &l.kind {
            LockoutKind::Controller { device_id, .. } => Notice::ControllerLocked {
                device_id: DeviceId::parse(device_id).ok().map(|_| device_id.clone()),
                minutes,
            },
            LockoutKind::Global => Notice::LoginsPaused { minutes },
            LockoutKind::SecondFactor => Notice::SecondFactorLocked,
        }
    }
}

/// From the shell to the agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellCommand {
    /// The local user ends this session ("Disconnect"; security rule 5).
    EndSession(SessionId),
    /// The answer to the trust prompt for `session`.
    TrustAnswer { session: SessionId, allow: bool },
    /// "Quit" in the tray menu.
    Quit,
    /// Windows is signing the user out, shutting down or restarting.
    SessionEnding,
}

/// The single-instance mutex name (design §8.3): `Local\rapport-agent`, or
/// one per data directory, so `--data-dir` can still run several agents on
/// one computer for tests. Case-insensitive like Windows paths.
pub fn instance_name(data_dir: Option<&Path>) -> String {
    const BASE: &str = r"Local\rapport-agent";
    let Some(dir) = data_dir else {
        return BASE.to_owned();
    };
    let dir = std::path::absolute(dir).unwrap_or_else(|_| dir.to_owned());
    // FNV-1a: stable across builds, unlike `DefaultHasher`.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in dir.to_string_lossy().to_lowercase().bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{BASE}-{h:016x}")
}

/// Device IDs as people read them: `123 4567 8901`.
pub fn display_id(id: &str) -> String {
    DeviceId::parse(id).map_or_else(|_| id.to_owned(), |d| d.to_string())
}

fn one(name: &'static str, value: impl Into<FluentValue<'static>>) -> Args<'static> {
    let mut a = Args::new();
    a.set(name, value);
    a
}

/// All texts the shell needs for one [`View`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Texts {
    pub tooltip: String,
    pub status: String,
    pub device_id: String,
    /// `None` without an active session (the item is not shown).
    pub disconnect: Option<String>,
    /// Opens the client's remote access settings (unattended design §2.1).
    pub settings: String,
    pub open_logs: String,
    pub autostart: String,
    pub quit: String,
    /// "<peer> is controlling this computer"; `None` hides the indicator.
    pub indicator: Option<String>,
    pub indicator_button: String,
}

pub fn texts(l: &Localizer, v: &View) -> Texts {
    let peer = v.sessions.first().map(|(_, d)| display_id(d));
    let status = match (&peer, v.status) {
        (Some(p), _) => l.format("agent-status-controlled", Some(&one("peer", p.clone()))),
        (None, ViewStatus::Connecting) => l.format("agent-status-connecting", None),
        (None, ViewStatus::Online) => l.format("agent-status-online", None),
        (None, ViewStatus::Offline(OfflineReason::Disconnected)) => {
            l.format("agent-status-offline", None)
        }
        (None, ViewStatus::Offline(OfflineReason::Revoked)) => {
            l.format("agent-status-revoked", None)
        }
        (None, ViewStatus::Offline(OfflineReason::UpgradeRequired)) => {
            l.format("agent-status-upgrade", None)
        }
        (None, ViewStatus::Offline(OfflineReason::InviteRequired)) => {
            l.format("agent-status-invite-required", None)
        }
        (None, ViewStatus::Offline(OfflineReason::InviteInvalid)) => {
            l.format("agent-status-invite-invalid", None)
        }
    };
    let device_id = match &v.device_id {
        Some(id) => l.format("agent-menu-device-id", Some(&one("id", display_id(id)))),
        None => l.format("agent-menu-device-id-none", None),
    };
    Texts {
        tooltip: l.format("agent-tray-tooltip", Some(&one("status", status.clone()))),
        status,
        device_id,
        disconnect: peer
            .as_ref()
            .map(|_| l.format("agent-menu-disconnect", None)),
        settings: l.format("agent-menu-settings", None),
        open_logs: l.format("agent-menu-open-logs", None),
        autostart: l.format("agent-menu-autostart", None),
        quit: l.format("agent-menu-quit", None),
        indicator: peer.map(|p| {
            let id = if v.recovering {
                "agent-banner-recovering"
            } else {
                "being-controlled-banner"
            };
            l.format(id, Some(&one("peer", p)))
        }),
        indicator_button: l.format("disconnect-button", None),
    }
}

/// Balloon title and text for a notice.
pub fn notice_text(l: &Localizer, n: &Notice) -> (String, String) {
    match n {
        Notice::ClockSkew { seconds } => (
            l.format("agent-notice-clock-skew-title", None),
            l.format(
                "agent-notice-clock-skew",
                Some(&one("seconds", seconds.unsigned_abs())),
            ),
        ),
        Notice::DeviceIdChanged { device_id } => (
            l.format("agent-notice-id-changed-title", None),
            l.format(
                "agent-notice-id-changed",
                Some(&one("id", display_id(device_id))),
            ),
        ),
        Notice::Revoked => (
            l.format("agent-notice-revoked-title", None),
            l.format("agent-notice-revoked", None),
        ),
        Notice::UpgradeRequired => (
            l.format("agent-notice-upgrade-title", None),
            l.format("agent-notice-upgrade", None),
        ),
        Notice::Invite(r) => (
            l.format("agent-notice-invite-title", None),
            l.format(
                if *r == OfflineReason::InviteInvalid {
                    "agent-notice-invite-invalid"
                } else {
                    "agent-notice-invite-required"
                },
                None,
            ),
        ),
        Notice::PipeTaken => (
            l.format("agent-notice-pipe-taken-title", None),
            l.format("agent-notice-pipe-taken", None),
        ),
        Notice::NoPassword => (
            l.format("agent-notice-no-password-title", None),
            l.format("agent-notice-no-password", None),
        ),
        Notice::ControllerLocked { device_id, minutes } => {
            let mut args = Args::new();
            args.set("minutes", *minutes);
            let text = match device_id {
                Some(id) => {
                    args.set("id", display_id(id));
                    l.format("agent-notice-controller-locked", Some(&args))
                }
                None => l.format("agent-notice-controller-locked-unknown", Some(&args)),
            };
            (l.format("agent-notice-controller-locked-title", None), text)
        }
        Notice::LoginsPaused { minutes } => (
            l.format("agent-notice-logins-paused-title", None),
            l.format(
                "agent-notice-logins-paused",
                Some(&one("minutes", *minutes)),
            ),
        ),
        Notice::SecondFactorLocked => (
            l.format("agent-notice-second-factor-locked-title", None),
            l.format("agent-notice-second-factor-locked", None),
        ),
        Notice::AuditUnavailable => (
            l.format("agent-notice-audit-unavailable-title", None),
            l.format("agent-notice-audit-unavailable", None),
        ),
        Notice::TrustedDeviceSelfJoined { device_id } => (
            l.format("agent-notice-trusted-added-title", None),
            l.format(
                "agent-notice-trusted-added",
                Some(&one("id", display_id(device_id))),
            ),
        ),
        Notice::TrustedDevicesExpired { count } => (
            l.format("agent-notice-trusted-expired-title", None),
            l.format("agent-notice-trusted-expired", Some(&one("count", *count))),
        ),
        Notice::ControllerListInvalid => (
            l.format("agent-notice-list-invalid-title", None),
            l.format("agent-notice-list-invalid", None),
        ),
    }
}

/// Texts of the trust confirm window (trusted-devices design §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptTexts {
    pub title: String,
    pub body: String,
    pub allow: String,
    pub deny: String,
}

pub fn prompt_texts(l: &Localizer, p: &TrustPrompt) -> PromptTexts {
    let mut args = Args::new();
    args.set("id", display_id(&p.device_id));
    args.set("name", p.name.clone());
    args.set("key", p.short_key.clone());
    PromptTexts {
        title: l.format("agent-trust-title", None),
        body: l.format("agent-trust-body", Some(&args)),
        allow: l.format("agent-trust-allow", None),
        deny: l.format("agent-trust-deny", None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(n: u8) -> SessionId {
        SessionId::from_bytes(&[n; 16]).unwrap()
    }

    /// Every text resolves (a missing message would show its ID).
    fn resolved(s: &str) {
        assert!(!s.contains("agent-"), "unresolved: {s}");
        assert!(!s.is_empty());
    }

    #[test]
    fn one_instance_per_data_directory() {
        let default = instance_name(None);
        assert_eq!(default, r"Local\rapport-agent");
        let a = instance_name(Some(Path::new("/tmp/A")));
        assert_ne!(a, default);
        assert!(a.starts_with(&default));
        assert_eq!(a, instance_name(Some(Path::new("/TMP/a"))));
        assert_ne!(a, instance_name(Some(Path::new("/tmp/b"))));
    }

    #[test]
    fn ids_are_grouped() {
        let id = DeviceId::from_body("1234567890").unwrap();
        assert_eq!(display_id(id.as_str()).split(' ').count(), 3);
        assert_eq!(display_id("bogus"), "bogus");
    }

    #[test]
    fn every_state_has_texts_in_both_languages() {
        for locale in ["en", "zh-CN"] {
            let l = Localizer::new(locale);
            let id = DeviceId::from_body("1234567890")
                .unwrap()
                .as_str()
                .to_owned();
            for status in [
                ViewStatus::Connecting,
                ViewStatus::Online,
                ViewStatus::Offline(OfflineReason::Disconnected),
                ViewStatus::Offline(OfflineReason::Revoked),
                ViewStatus::Offline(OfflineReason::UpgradeRequired),
                ViewStatus::Offline(OfflineReason::InviteRequired),
                ViewStatus::Offline(OfflineReason::InviteInvalid),
            ] {
                let v = View {
                    status,
                    device_id: Some(id.clone()),
                    ..Default::default()
                };
                let t = texts(&l, &v);
                for s in [
                    &t.tooltip,
                    &t.status,
                    &t.device_id,
                    &t.settings,
                    &t.open_logs,
                    &t.autostart,
                    &t.quit,
                ] {
                    resolved(s);
                }
                assert!(t.indicator.is_none() && t.disconnect.is_none());
            }
            let t = texts(&l, &View::default());
            resolved(&t.device_id);
            for n in [
                Notice::ClockSkew { seconds: -90 },
                Notice::DeviceIdChanged {
                    device_id: id.clone(),
                },
                Notice::Revoked,
                Notice::UpgradeRequired,
                Notice::Invite(OfflineReason::InviteRequired),
                Notice::Invite(OfflineReason::InviteInvalid),
                Notice::PipeTaken,
                Notice::NoPassword,
                Notice::AuditUnavailable,
                Notice::ControllerLocked {
                    device_id: Some("12345678901".into()),
                    minutes: 15,
                },
                Notice::ControllerLocked {
                    device_id: None,
                    minutes: 1,
                },
                Notice::LoginsPaused { minutes: 10 },
                Notice::SecondFactorLocked,
                Notice::TrustedDeviceSelfJoined {
                    device_id: id.clone(),
                },
                Notice::TrustedDevicesExpired { count: 2 },
                Notice::ControllerListInvalid,
            ] {
                let (title, text) = notice_text(&l, &n);
                resolved(&title);
                resolved(&text);
            }
        }
    }

    #[test]
    fn the_trust_prompt_names_the_device_and_key() {
        for lang in ["en", "zh-CN"] {
            let l = Localizer::new(lang);
            let id = DeviceId::from_body("9876543210").unwrap();
            let p = TrustPrompt {
                session: sid(1),
                name: "Laptop".into(),
                device_id: id.as_str().to_owned(),
                short_key: "0123456789abcdef".into(),
            };
            let t = prompt_texts(&l, &p);
            for s in [&t.title, &t.body, &t.allow, &t.deny] {
                resolved(s);
            }
            assert!(t.body.contains(&id.to_string()));
            assert!(t.body.contains("Laptop"));
            assert!(t.body.contains("0123456789abcdef"));
        }
    }

    #[test]
    fn a_session_shows_the_indicator_with_the_peer() {
        let l = Localizer::new("en");
        let peer = DeviceId::from_body("9876543210").unwrap();
        let v = View {
            status: ViewStatus::Online,
            sessions: vec![(sid(1), peer.as_str().to_owned())],
            ..Default::default()
        };
        let t = texts(&l, &v);
        let shown = peer.to_string();
        assert!(t.indicator.as_deref().unwrap().contains(&shown));
        assert!(t.status.contains(&shown));
        assert!(t.disconnect.is_some());
        resolved(&t.indicator_button);
    }

    #[test]
    fn a_broken_connection_is_shown_with_the_disconnect_button_kept() {
        for lang in ["en", "zh-CN"] {
            let l = Localizer::new(lang);
            let peer = DeviceId::from_body("9876543210").unwrap();
            let mut v = View {
                status: ViewStatus::Online,
                sessions: vec![(sid(1), peer.as_str().to_owned())],
                ..Default::default()
            };
            let normal = texts(&l, &v).indicator.unwrap();
            v.recovering = true;
            let t = texts(&l, &v);
            let shown = t.indicator.unwrap();
            assert_ne!(shown, normal);
            assert!(shown.contains(&peer.to_string()));
            resolved(&shown);
            // Security rule 5: the button stays.
            assert!(t.disconnect.is_some());
        }
    }
}
