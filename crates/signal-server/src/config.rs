//! Server configuration (TOML file). Secrets (TURN keys) are read from
//! separate files and never logged (`docs/milestones.md` 2.3, decision 7).

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use zeroize::Zeroizing;

/// Raw configuration as written in the TOML file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    /// Address to listen on. TLS is terminated by the reverse proxy in front,
    /// so this should be a loopback or private address.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Reverse proxies whose `X-Forwarded-For` header is trusted. Requests
    /// from any other address use the TCP peer address as the client IP.
    #[serde(default)]
    pub trusted_proxies: Vec<IpAddr>,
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
    pub turn: FileTurnConfig,
    #[serde(default)]
    pub limits: Limits,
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
    pub messages_per_s: u32,
    pub message_burst: u32,
    pub registrations_per_ip_per_hour: u32,
    pub connect_requests_per_ip_per_min: u32,
    pub connect_requests_per_target_per_min: u32,
    pub max_watches: usize,
    pub max_sessions_per_device: usize,
    pub turn_ttl_s: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            handshake_timeout_s: 10,
            heartbeat_interval_s: 30,
            session_ttl_s: 90,
            max_connections_per_ip: 20,
            messages_per_s: 20,
            message_burst: 50,
            registrations_per_ip_per_hour: 5,
            connect_requests_per_ip_per_min: 30,
            connect_requests_per_target_per_min: 20,
            max_watches: 20,
            max_sessions_per_device: 16,
            turn_ttl_s: 600,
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
    pub trusted_proxies: Vec<IpAddr>,
    pub database: PathBuf,
    pub server_id: String,
    pub min_client_version: Version,
    pub download_url: String,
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
}

impl Config {
    /// Reads the TOML file at `path` and the secret files it names.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        let file: FileConfig = toml::from_str(&text)?;
        let first = file
            .turn
            .secret_files
            .first()
            .ok_or(ConfigError::NoTurnSecret)?;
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
        Ok(Self {
            listen: file.listen,
            trusted_proxies: file.trusted_proxies,
            database: file.database,
            server_id: file.server_id,
            min_client_version: Version::parse(&file.min_client_version)
                .ok_or(ConfigError::BadVersion)?,
            download_url: file.download_url,
            turn_secret,
            turn_servers: file.turn.servers,
            limits: file.limits,
        })
    }
}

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
        assert_eq!(cfg.turn_servers.len(), 1);
        assert!(!format!("{cfg:?}").contains("\"k\""));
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
