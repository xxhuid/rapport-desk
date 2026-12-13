//! The agent's files in its data directory (`docs/stage2-agent-design.md`
//! §4.1). Where that directory is, and how it is created, lives in
//! `rapport_keystore::data_dir` (shared with the controller).

use std::path::{Path, PathBuf};

use rapport_keystore::data_dir::DataDir;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentPaths {
    data: DataDir,
}

impl AgentPaths {
    /// `dir` is the data directory (it holds `agent.toml`, `secrets\`, ...).
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            data: DataDir::new(dir),
        }
    }

    pub fn data(&self) -> &DataDir {
        &self.data
    }

    pub fn dir(&self) -> &Path {
        self.data.dir()
    }

    pub fn secrets_dir(&self) -> PathBuf {
        self.data.secrets_dir()
    }

    pub fn config_file(&self) -> PathBuf {
        self.dir().join("agent.toml")
    }

    pub fn state_file(&self) -> PathBuf {
        self.dir().join("state.toml")
    }

    /// Taken by every process that changes the TOTP record (review R1).
    /// Not secret: when the password was set and the local settings
    /// lockout (design 2.7 §3).
    pub fn settings_file(&self) -> PathBuf {
        self.dir().join("settings.toml")
    }

    /// Remote login failures and lockouts (task 2.8), kept across restarts.
    pub fn auth_limits_file(&self) -> PathBuf {
        self.dir().join("auth-limits.toml")
    }

    /// The audit log (task 2.10).
    /// The signed controller list (trusted devices, allow list).
    pub fn controllers_file(&self) -> PathBuf {
        self.dir().join("controllers.json")
    }

    /// Controllers that tried to connect recently (not signed: hints).
    pub fn recent_controllers_file(&self) -> PathBuf {
        self.dir().join("recent-controllers.json")
    }

    pub fn audit_dir(&self) -> PathBuf {
        self.dir().join("audit")
    }

    /// Where the audit log ended, kept outside its directory (audit
    /// design §4.2).
    pub fn audit_head_file(&self) -> PathBuf {
        self.dir().join("audit-head.toml")
    }

    pub fn totp_lock_file(&self) -> PathBuf {
        self.secrets_dir().join("totp.lock")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.data.logs_dir()
    }
}

impl From<DataDir> for AgentPaths {
    fn from(data: DataDir) -> Self {
        Self { data }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout() {
        let p = AgentPaths::new("d");
        assert_eq!(p.secrets_dir(), Path::new("d").join("secrets"));
        assert_eq!(p.config_file(), Path::new("d").join("agent.toml"));
        assert_eq!(p.state_file(), Path::new("d").join("state.toml"));
        assert_eq!(p.logs_dir(), Path::new("d").join("logs"));
        assert_eq!(
            p.totp_lock_file(),
            Path::new("d").join("secrets").join("totp.lock")
        );
    }
}
