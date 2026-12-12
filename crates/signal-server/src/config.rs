//! Server configuration (TOML file). Secrets (TURN keys) are read from
//! separate files and never logged (`docs/milestones.md` 2.3, decision 7).

use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::net::IpNet;

/// Raw configuration as written in the TOML file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    /// Address to listen on. TLS is terminated by the reverse proxy in front,
    /// so this should be a loopback or private address.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Reverse proxies whose `X-Forwarded-For` header is trusted, as
    /// addresses or CIDR ranges (`"127.0.0.1"`, `"172.16.0.0/12"`). Requests
    /// from any other address use the TCP peer address as the client IP.
    #[serde(default)]
    pub trusted_proxies: Vec<IpNet>,
    /// SQLite database file.
    pub database: PathBuf,
    /// Identifier sent in `ServerHello` (e.g. the host name).
    pub server_id: String,
    /// Clients older than this get `UPGRADE_REQUIRED` (SemVer `x.y.z`).
    #[serde(default = "default_min_client_version")]
    pub min_client_version: String,
    /// Sent with `UPGRADE_REQUIRED` as `args.download_url`.
    #[serde(default)]
    pub download_url: String,
    /// Who may register a new device (`docs/protocol.md` §4.2, ADR 0004).
    #[serde(default)]
    pub registration: RegistrationMode,
    pub turn: FileTurnConfig,
    #[serde(default)]
    pub limits: Limits,
}

/// `registration = "invite" | "open"`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RegistrationMode {
    /// A new device needs an invite code (or an `allow-key` entry).
    #[default]
    Invite,
    /// Anyone may register (development, closed networks).
    Open,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTurnConfig {
    /// Files holding coturn `static-auth-secret` values. The first one signs
    /// new credentials; keep the previous one listed in coturn during
    /// rotation.
    pub secret_files: Vec<PathBuf>,
    #[serde(default)]
    pub servers: Vec<TurnServerConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnServerConfig {
    pub region: String,
    pub urls: Vec<String>,
}

/// Limits from `docs/protocol.md` §4 / §11 and `docs/security.md` §6.1.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    pub handshake_timeout_s: u64,
    pub heartbeat_interval_s: u32,
    pub session_ttl_s: u32,
    pub max_connections_per_ip: u32,
    pub new_connections_per_ip_per_min: u32,
    pub messages_per_s: u32,
    pub message_burst: u32,
    pub registrations_per_ip_per_hour: u32,
    pub connect_requests_per_ip_per_min: u32,
    pub connect_requests_per_target_per_min: u32,
    pub max_watches: usize,
    pub max_sessions_per_device: usize,
    /// Of those, at most this many not yet answered by the agent.
    pub max_pending_per_target: usize,
    /// Unanswered sessions one controller may hold towards one target.
    pub max_pending_per_pair: usize,
    pub turn_ttl_s: u64,
    /// Second gate on logins (`docs/security.md` §4.4): consecutive failed
    /// logins from one controller to one target before its requests there
    /// are refused for `auth_lock_s`, doubling up to `auth_lock_max_s`.
    pub auth_fail_per_pair: u32,
    pub auth_lock_s: u64,
    pub auth_lock_max_s: u64,
    /// Failed logins a minute on one target before, for
    /// `auth_target_lock_s`, only controllers it knows get through.
    pub auth_fail_per_target_per_min: u32,
    pub auth_target_lock_s: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            handshake_timeout_s: 10,
            heartbeat_interval_s: 30,
            session_ttl_s: 90,
            max_connections_per_ip: 20,
            new_connections_per_ip_per_min: 60,
            messages_per_s: 20,
            message_burst: 50,
            registrations_per_ip_per_hour: 5,
            connect_requests_per_ip_per_min: 30,
            connect_requests_per_target_per_min: 20,
            max_watches: 20,
            max_sessions_per_device: 16,
            max_pending_per_target: 8,
            max_pending_per_pair: 2,
            turn_ttl_s: 600,
            auth_fail_per_pair: 5,
            auth_lock_s: 900,
            auth_lock_max_s: 86_400,
            auth_fail_per_target_per_min: 30,
            auth_target_lock_s: 600,
        }
    }
}

impl Limits {
    pub fn handshake_timeout(&self) -> Duration {
        Duration::from_secs(self.handshake_timeout_s)
    }

    pub fn session_ttl(&self) -> Duration {
        Duration::from_secs(u64::from(self.session_ttl_s))
    }

    /// Rejects values that would leave the server unusable or unprotected.
    fn validate(&self) -> Result<(), ConfigError> {
        let positive = [
            ("handshake_timeout_s", self.handshake_timeout_s),
            ("heartbeat_interval_s", u64::from(self.heartbeat_interval_s)),
            (
                "max_connections_per_ip",
                u64::from(self.max_connections_per_ip),
            ),
            (
                "new_connections_per_ip_per_min",
                u64::from(self.new_connections_per_ip_per_min),
            ),
            ("messages_per_s", u64::from(self.messages_per_s)),
            (
                "registrations_per_ip_per_hour",
                u64::from(self.registrations_per_ip_per_hour),
            ),
            (
                "connect_requests_per_ip_per_min",
                u64::from(self.connect_requests_per_ip_per_min),
            ),
            (
                "connect_requests_per_target_per_min",
                u64::from(self.connect_requests_per_target_per_min),
            ),
            ("max_pending_per_pair", self.max_pending_per_pair as u64),
            ("turn_ttl_s", self.turn_ttl_s),
            ("auth_fail_per_pair", u64::from(self.auth_fail_per_pair)),
            ("auth_lock_s", self.auth_lock_s),
            (
                "auth_fail_per_target_per_min",
                u64::from(self.auth_fail_per_target_per_min),
            ),
            ("auth_target_lock_s", self.auth_target_lock_s),
        ];
        for (name, v) in positive {
            if v == 0 {
                return Err(ConfigError::BadLimit(name, "must be at least 1"));
            }
        }
        if self.handshake_timeout_s > 300 {
            return Err(ConfigError::BadLimit("handshake_timeout_s", "at most 300"));
        }
        if self.message_burst < self.messages_per_s {
            return Err(ConfigError::BadLimit(
                "message_burst",
                "must be at least messages_per_s",
            ));
        }
        // Two missed heartbeats must still fit in the TTL (§4.3).
        if u64::from(self.session_ttl_s) < 2 * u64::from(self.heartbeat_interval_s) {
            return Err(ConfigError::BadLimit(
                "session_ttl_s",
                "must be at least twice heartbeat_interval_s",
            ));
        }
        if self.max_pending_per_target == 0
            || self.max_pending_per_target > self.max_sessions_per_device
        {
            return Err(ConfigError::BadLimit(
                "max_pending_per_target",
                "must be between 1 and max_sessions_per_device",
            ));
        }
        if self.max_pending_per_pair > self.max_pending_per_target {
            return Err(ConfigError::BadLimit(
                "max_pending_per_pair",
                "must not exceed max_pending_per_target",
            ));
        }
        // At least the server's own authentication limit (90 s, §4.5), or a
        // lockout could end before the attempts that caused it do.
        if self.auth_lock_s < 90 {
            return Err(ConfigError::BadLimit("auth_lock_s", "at least 90"));
        }
        if !(self.auth_lock_s..=7 * 86_400).contains(&self.auth_lock_max_s) {
            return Err(ConfigError::BadLimit(
                "auth_lock_max_s",
                "between auth_lock_s and 604800",
            ));
        }
        if self.auth_target_lock_s > 86_400 {
            return Err(ConfigError::BadLimit("auth_target_lock_s", "at most 86400"));
        }
        if !(60..=86_400).contains(&self.turn_ttl_s) {
            return Err(ConfigError::BadLimit("turn_ttl_s", "between 60 and 86400"));
        }
        Ok(())
    }
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8080))
}

fn default_min_client_version() -> String {
    "0.0.0".into()
}

/// A TURN shared secret. Zeroized on drop, never printed.
#[derive(Clone)]
pub struct TurnSecret(Zeroizing<Vec<u8>>);

impl TurnSecret {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for TurnSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TurnSecret([REDACTED])")
    }
}

/// Configuration ready to run.
#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub trusted_proxies: Vec<IpNet>,
    pub database: PathBuf,
    pub server_id: String,
    pub min_client_version: Version,
    pub download_url: String,
    pub registration: RegistrationMode,
    /// Signs new TURN credentials.
    pub turn_secret: TurnSecret,
    pub turn_servers: Vec<TurnServerConfig>,
    pub limits: Limits,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid configuration: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("min_client_version is not x.y.z")]
    BadVersion,
    #[error("turn.secret_files must list at least one file")]
    NoTurnSecret,
    #[error("TURN secret file {0} is empty")]
    EmptyTurnSecret(PathBuf),
    #[error("server_id must not be empty")]
    NoServerId,
    #[error("TURN server {0} lists no URLs")]
    NoTurnUrls(String),
    #[error("TURN server region {0:?}: use 1 to 16 lowercase letters and digits")]
    BadTurnRegion(String),
    #[error("limits.{0}: {1}")]
    BadLimit(&'static str, &'static str),
}

impl FileConfig {
    /// Reads and parses the TOML file only (the admin commands need no
    /// secrets).
    pub fn read(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        Ok(toml::from_str(&text)?)
    }
}

impl Config {
    /// Reads the TOML file at `path` and the secret files it names.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let file = FileConfig::read(path)?;
        let first = file
            .turn
            .secret_files
            .first()
            .ok_or(ConfigError::NoTurnSecret)?;
        warn_if_readable_by_others(first);
        let raw = Zeroizing::new(std::fs::read(first).map_err(|source| ConfigError::Read {
            path: first.clone(),
            source,
        })?);
        // coturn reads the secret as text; trailing newlines are not part of it.
        let trimmed = raw.trim_ascii_end();
        if trimmed.is_empty() {
            return Err(ConfigError::EmptyTurnSecret(first.clone()));
        }
        Self::from_file(file, TurnSecret::new(trimmed.to_vec()))
    }

    /// Builds a configuration from parsed values (also used by tests).
    pub fn from_file(file: FileConfig, turn_secret: TurnSecret) -> Result<Self, ConfigError> {
        if file.server_id.trim().is_empty() {
            return Err(ConfigError::NoServerId);
        }
        if let Some(s) = file.turn.servers.iter().find(|s| s.urls.is_empty()) {
            return Err(ConfigError::NoTurnUrls(s.region.clone()));
        }
        // Clients drop path reports whose region is not such a code
        // (`docs/stage2-ice-recovery-design.md` §4.3).
        let region_ok = |r: &str| {
            (1..=16).contains(&r.len())
                && r.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        };
        if let Some(s) = file.turn.servers.iter().find(|s| !region_ok(&s.region)) {
            return Err(ConfigError::BadTurnRegion(s.region.clone()));
        }
        file.limits.validate()?;
        Ok(Self {
            listen: file.listen,
            trusted_proxies: file.trusted_proxies,
            database: file.database,
            server_id: file.server_id,
            min_client_version: Version::parse(&file.min_client_version)
                .ok_or(ConfigError::BadVersion)?,
            download_url: file.download_url,
            registration: file.registration,
            turn_secret,
            turn_servers: file.turn.servers,
            limits: file.limits,
        })
    }
}

/// `docs/security.md` §6.3: secret files should be `0400`/`0600`.
#[cfg(unix)]
fn warn_if_readable_by_others(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path) {
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            tracing::warn!(
                file = %path.display(),
                mode = format!("{mode:o}"),
                "TURN secret file is accessible to group or others; use 0400 or 0600"
            );
        }
    }
}

#[cfg(not(unix))]
fn warn_if_readable_by_others(_path: &Path) {}

/// A `major.minor.patch` version; pre-release and build suffixes are ignored
/// for the minimum-version check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u64, pub u64, pub u64);

impl Version {
    pub fn parse(s: &str) -> Option<Self> {
        let core = s.split(['-', '+']).next()?;
        let mut parts = core.split('.');
        let mut next = || -> Option<u64> {
            let p = parts.next()?;
            if p.is_empty() || p.len() > 9 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            p.parse().ok()
        };
        let v = Self(next()?, next()?, next()?);
        parts.next().is_none().then_some(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_mode_is_invite_or_open() {
        #[derive(Deserialize)]
        struct M {
            registration: RegistrationMode,
        }
        let m: M = toml::from_str("registration = \"open\"").expect("open");
        assert_eq!(m.registration, RegistrationMode::Open);
        let m: M = toml::from_str("registration = \"invite\"").expect("invite");
        assert_eq!(m.registration, RegistrationMode::Invite);
        assert!(toml::from_str::<M>("registration = \"anyone\"").is_err());
    }

    #[test]
    fn parses_versions() {
        assert_eq!(Version::parse("0.3.2"), Some(Version(0, 3, 2)));
        assert_eq!(Version::parse("1.0.0-beta.1"), Some(Version(1, 0, 0)));
        assert!(Version::parse("1.0").is_none());
        assert!(Version::parse("1.0.0.0").is_none());
        assert!(Version::parse("a.b.c").is_none());
        assert!(Version::parse("").is_none());
        assert!(Version(0, 10, 0) > Version(0, 9, 9));
    }

    #[test]
    fn parses_minimal_file() {
        let file: FileConfig = toml::from_str(
            r#"
            database = "signal.db"
            server_id = "s1"
            [turn]
            secret_files = ["/run/secrets/turn"]
            [[turn.servers]]
            region = "usw"
            urls = ["turn:turn.example.com:3478?transport=udp"]
            "#,
        )
        .expect("valid TOML");
        let cfg = Config::from_file(file, TurnSecret::new(b"k".to_vec())).expect("valid");
        assert_eq!(cfg.listen, default_listen());
        assert_eq!(cfg.limits.max_watches, 20);
        // Invite-only unless the file says otherwise (ADR 0004).
        assert_eq!(cfg.registration, RegistrationMode::Invite);
        assert_eq!(cfg.turn_servers.len(), 1);
        assert!(!format!("{cfg:?}").contains("\"k\""));
    }

    #[test]
    fn turn_regions_must_be_short_lowercase_codes() {
        let load = |region: &str| {
            let file: FileConfig = toml::from_str(&format!(
                r#"
                database = "signal.db"
                server_id = "s1"
                [turn]
                secret_files = ["/run/secrets/turn"]
                [[turn.servers]]
                region = "{region}"
                urls = ["stun:turn.example.com:3478"]
                "#
            ))
            .expect("valid TOML");
            Config::from_file(file, TurnSecret::new(b"k".to_vec()))
        };
        assert!(load("usw").is_ok());
        assert!(load("hk2").is_ok());
        for bad in ["", "USW", "us-west", "abcdefghijklmnopq"] {
            assert!(
                matches!(load(bad), Err(ConfigError::BadTurnRegion(_))),
                "{bad:?}"
            );
        }
    }

    /// The shipped files must stay loadable as the configuration evolves.
    #[test]
    fn shipped_config_files_are_valid() {
        for (name, text) in [
            (
                "signal.example.toml",
                include_str!("../signal.example.toml"),
            ),
            (
                "deploy/signal/signal.toml",
                include_str!("../../../deploy/signal/signal.toml"),
            ),
        ] {
            let file: FileConfig = toml::from_str(text).unwrap_or_else(|e| panic!("{name}: {e}"));
            Config::from_file(file, TurnSecret::new(b"k".to_vec()))
                .unwrap_or_else(|e| panic!("{name}: {e}"));
        }
        let deploy: FileConfig =
            toml::from_str(include_str!("../../../deploy/signal/signal.toml")).expect("valid");
        assert_eq!(deploy.registration, RegistrationMode::Invite);
        assert_eq!(deploy.listen, default_listen());
        assert_eq!(deploy.turn.secret_files.len(), 1);
    }

    fn limits(tweak: impl FnOnce(&mut Limits)) -> Result<(), ConfigError> {
        let mut l = Limits::default();
        tweak(&mut l);
        l.validate()
    }

    #[test]
    fn validates_limits() {
        assert!(limits(|_| {}).is_ok());
        assert!(limits(|l| l.messages_per_s = 0).is_err());
        assert!(limits(|l| l.auth_fail_per_pair = 0).is_err());
        assert!(limits(|l| l.auth_fail_per_target_per_min = 0).is_err());
        assert!(limits(|l| l.auth_lock_max_s = 600).is_err());
        assert!(limits(|l| l.auth_lock_max_s = 8 * 86_400).is_err());
        assert!(limits(|l| l.auth_target_lock_s = 0).is_err());
        assert!(limits(|l| l.auth_lock_s = 60).is_err());
        assert!(limits(|l| l.max_connections_per_ip = 0).is_err());
        assert!(limits(|l| l.session_ttl_s = 45).is_err());
        assert!(limits(|l| l.message_burst = 10).is_err());
        assert!(limits(|l| l.max_pending_per_target = 17).is_err());
        assert!(limits(|l| l.max_pending_per_pair = 9).is_err());
        assert!(limits(|l| l.turn_ttl_s = 10).is_err());
    }

    #[test]
    fn parses_proxy_ranges() {
        let file: FileConfig = toml::from_str(
            r#"
            trusted_proxies = ["127.0.0.1", "172.16.0.0/12", "fd00::/8"]
            database = "x"
            server_id = "s"
            [turn]
            secret_files = ["k"]
            "#,
        )
        .expect("valid");
        assert_eq!(file.trusted_proxies.len(), 3);
        let bad: Result<FileConfig, _> = toml::from_str(
            r#"
            trusted_proxies = ["10.0.0.0/40"]
            database = "x"
            server_id = "s"
            [turn]
            secret_files = ["k"]
            "#,
        );
        assert!(bad.is_err());
    }

    #[test]
    fn rejects_unknown_fields() {
        let r: Result<FileConfig, _> = toml::from_str(
            r#"
            database = "x"
            server_id = "s"
            typo = 1
            [turn]
            secret_files = []
            "#,
        );
        assert!(r.is_err());
    }
}
