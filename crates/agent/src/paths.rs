//! Where the agent keeps its files (`docs/stage2-agent-design.md` §4.1).
//!
//! Stage 2 runs as the signed-in user, so everything lives in the user's
//! profile (Windows: `%LOCALAPPDATA%\Rapport`). Stage 3 moves the secrets to
//! a SYSTEM-only directory.

use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct AgentPaths {
    root: PathBuf,
}

impl AgentPaths {
    /// `root` is the `Rapport` directory, e.g. `%LOCALAPPDATA%\Rapport`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// The default location for the current OS user, if it can be found.
    pub fn for_current_user() -> Option<Self> {
        default_root().map(Self::new)
    }

    pub fn agent_dir(&self) -> PathBuf {
        self.root.join("agent")
    }

    pub fn secrets_dir(&self) -> PathBuf {
        self.agent_dir().join("secrets")
    }

    pub fn config_file(&self) -> PathBuf {
        self.agent_dir().join("agent.toml")
    }

    pub fn state_file(&self) -> PathBuf {
        self.agent_dir().join("state.toml")
    }

    /// Taken by every process that changes the TOTP record (review R1).
    pub fn totp_lock_file(&self) -> PathBuf {
        self.secrets_dir().join("totp.lock")
    }

    // File logging arrives in task 2.4 step 5.
    #[allow(dead_code)]
    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }
}

fn env_dir(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

#[cfg(windows)]
fn default_root() -> Option<PathBuf> {
    env_dir("LOCALAPPDATA").map(|p| p.join("Rapport"))
}

#[cfg(target_os = "macos")]
fn default_root() -> Option<PathBuf> {
    env_dir("HOME").map(|p| p.join("Library/Application Support/Rapport"))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn default_root() -> Option<PathBuf> {
    env_dir("XDG_DATA_HOME")
        .or_else(|| env_dir("HOME").map(|p| p.join(".local/share")))
        .map(|p| p.join("rapport"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn layout() {
        let p = AgentPaths::new("root");
        assert_eq!(
            p.secrets_dir(),
            Path::new("root").join("agent").join("secrets")
        );
        assert_eq!(
            p.config_file(),
            Path::new("root").join("agent").join("agent.toml")
        );
        assert_eq!(p.logs_dir(), Path::new("root").join("logs"));
    }
}
