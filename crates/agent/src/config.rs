//! `agent.toml`: user-editable settings, no secrets
//! (`docs/stage2-agent-design.md` §4.1, §5.1).

use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::signal::url::{self, Endpoint};

/// Written when no configuration exists yet, so the owner has a file to edit.
const TEMPLATE: &str = r#"# Rapport agent settings.
#
# Signaling server addresses, tried in order. Only wss:// is accepted, except
# ws:// to this computer (127.0.0.1, ::1, localhost) for development.
signal_urls = []

# Start the agent when this user signs in.
autostart = true
"#;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    #[serde(default)]
    pub signal_urls: Vec<String>,
    #[serde(default = "default_true")]
    pub autostart: bool,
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
        Self::parse(&text).map_err(|message| ConfigError::Invalid {
            path: shown,
            message,
        })
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let cfg: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        cfg.endpoints()?;
        Ok(cfg)
    }

    /// Turns autostart on or off in the file (the tray's menu item). Only the
    /// `autostart` line changes; comments and other settings stay.
    // Only the Windows tray has the menu item yet.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn set_autostart(path: &Path, on: bool) -> Result<(), ConfigError> {
        let shown = path.display().to_string();
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: shown.clone(),
            source,
        })?;
        let new = with_autostart(&text, on);
        Self::parse(&new).map_err(|message| ConfigError::Invalid {
            path: shown.clone(),
            message,
        })?;
        std::fs::write(path, new).map_err(|source| ConfigError::Io {
            path: shown,
            source,
        })
    }

    /// The signaling addresses, validated.
    pub fn endpoints(&self) -> Result<Vec<Endpoint>, String> {
        self.signal_urls
            .iter()
            .map(|u| url::parse(u).map_err(|e| format!("signal_urls: {u}: {e}")))
            .collect()
    }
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
    fn rejects_bad_urls_and_unknown_keys() {
        assert!(AgentConfig::parse("signal_urls = [\"ws://example.com/v1/ws\"]").is_err());
        assert!(AgentConfig::parse("signal_urls = [\"https://example.com\"]").is_err());
        assert!(AgentConfig::parse("signal_url = []").is_err());
        assert!(AgentConfig::parse("signal_urls = [\"ws://127.0.0.1:9/v1/ws\"]").is_ok());
    }
}
