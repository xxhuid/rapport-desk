//! Where the agent keeps its files (`docs/stage2-agent-design.md` §4.1,
//! `docs/security.md` §5.3.1).
//!
//! [`AgentPaths`] is the data directory itself; every file sits under it.
//!
//! Defaults:
//! * **Windows release builds**: `<program directory>\data\machine\`, found
//!   from the program's own path, not the working directory. Data follows
//!   the installation: installed on D:, nothing lands on C:. If that
//!   directory cannot be written, the agent stops and asks for
//!   `--data-dir`; it never falls back to C:.
//! * **Windows debug builds**: `%LOCALAPPDATA%\Rapport\agent\` (a debug
//!   binary lives in `target\debug\`, and `cargo clean` would delete the
//!   device identity with it).
//! * **macOS / Linux**: the user's data directory, until their installers
//!   exist (stage 3).
//!
//! Release builds used `%LOCALAPPDATA%\Rapport\agent\` before step 5; that
//! is the legacy location [`crate::migrate`] moves data from.

use std::path::{Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentPaths {
    dir: PathBuf,
}

impl AgentPaths {
    /// `dir` is the data directory (it holds `agent.toml`, `secrets\`, ...).
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn secrets_dir(&self) -> PathBuf {
        self.dir.join("secrets")
    }

    pub fn config_file(&self) -> PathBuf {
        self.dir.join("agent.toml")
    }

    pub fn state_file(&self) -> PathBuf {
        self.dir.join("state.toml")
    }

    /// Taken by every process that changes the TOTP record (review R1).
    pub fn totp_lock_file(&self) -> PathBuf {
        self.secrets_dir().join("totp.lock")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.dir.join("logs")
    }
}

#[derive(Debug, Error)]
pub enum PathError {
    #[error("cannot find the program's own path: {0}")]
    Exe(std::io::Error),
    #[error("cannot find the user data directory")]
    NoProfile,
    #[error(
        "cannot write to {dir} ({source}); install Rapport in a writable folder or start it with --data-dir"
    )]
    NotWritable { dir: String, source: std::io::Error },
}

/// The default data directory and, if data may still sit in an older
/// default location, that location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Defaults {
    pub data: AgentPaths,
    pub legacy: Option<AgentPaths>,
    /// The directory to restrict to this user and SYSTEM when it is
    /// created (`<program directory>\data`).
    pub restrict: Option<PathBuf>,
}

/// The defaults for this build and computer.
pub fn defaults() -> Result<Defaults, PathError> {
    if cfg!(windows) {
        let exe = std::env::current_exe().map_err(PathError::Exe)?;
        let local = env_dir("LOCALAPPDATA");
        choose_windows(&exe, local.as_deref(), !cfg!(debug_assertions))
    } else {
        let root = user_root().ok_or(PathError::NoProfile)?;
        Ok(Defaults {
            data: AgentPaths::new(root.join("agent")),
            legacy: None,
            restrict: None,
        })
    }
}

/// The Windows rules, as a pure function for the tests.
fn choose_windows(
    exe: &Path,
    local_app_data: Option<&Path>,
    release: bool,
) -> Result<Defaults, PathError> {
    let legacy = local_app_data.map(|l| AgentPaths::new(l.join("Rapport").join("agent")));
    if !release {
        let data = legacy.ok_or(PathError::NoProfile)?;
        return Ok(Defaults {
            data,
            legacy: None,
            restrict: None,
        });
    }
    let install = exe.parent().ok_or_else(|| {
        PathError::Exe(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "the program path has no directory",
        ))
    })?;
    let data_root = install.join("data");
    Ok(Defaults {
        data: AgentPaths::new(data_root.join("machine")),
        legacy,
        restrict: Some(data_root),
    })
}

/// Creates the data directory if needed and checks that it can be written.
/// `restrict` (if given and not there yet) is created first and limited to
/// the current user and SYSTEM (design §4.1: new folders on D: let every
/// signed-in user change them).
pub fn prepare(paths: &AgentPaths, restrict: Option<&Path>) -> Result<(), PathError> {
    let not_writable = |dir: &Path, source| PathError::NotWritable {
        dir: dir.display().to_string(),
        source,
    };
    if let Some(root) = restrict
        && !root.exists()
    {
        std::fs::create_dir_all(root).map_err(|e| not_writable(root, e))?;
        crate::acl::restrict_to_user_and_system(root).map_err(|e| not_writable(root, e))?;
    }
    let dir = paths.dir();
    std::fs::create_dir_all(dir).map_err(|e| not_writable(dir, e))?;
    // A directory can exist and still refuse new files (Program Files).
    let probe = dir.join(".write-test");
    std::fs::write(&probe, b"").map_err(|e| not_writable(dir, e))?;
    let _ = std::fs::remove_file(&probe);
    Ok(())
}

fn env_dir(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

#[cfg(target_os = "macos")]
fn user_root() -> Option<PathBuf> {
    env_dir("HOME").map(|p| p.join("Library/Application Support/Rapport"))
}

#[cfg(not(target_os = "macos"))]
fn user_root() -> Option<PathBuf> {
    env_dir("XDG_DATA_HOME")
        .or_else(|| env_dir("HOME").map(|p| p.join(".local/share")))
        .map(|p| p.join("rapport"))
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

    #[test]
    fn release_follows_the_program_directory() {
        let exe = Path::new("D:/Apps/Rapport/rapport-agent.exe");
        let local = Path::new("C:/Users/u/AppData/Local");
        let d = choose_windows(exe, Some(local), true).unwrap();
        assert_eq!(
            d.data.dir(),
            Path::new("D:/Apps/Rapport").join("data").join("machine")
        );
        assert_eq!(
            d.restrict.as_deref(),
            Some(Path::new("D:/Apps/Rapport").join("data").as_path())
        );
        assert_eq!(d.legacy.unwrap().dir(), local.join("Rapport").join("agent"));
        // No profile needed in release builds.
        assert!(choose_windows(exe, None, true).unwrap().legacy.is_none());
    }

    #[test]
    fn debug_keeps_the_profile_directory() {
        let exe = Path::new("D:/src/target/debug/rapport-agent.exe");
        let local = Path::new("C:/Users/u/AppData/Local");
        let d = choose_windows(exe, Some(local), false).unwrap();
        assert_eq!(d.data.dir(), local.join("Rapport").join("agent"));
        assert!(d.legacy.is_none() && d.restrict.is_none());
        assert!(matches!(
            choose_windows(exe, None, false),
            Err(PathError::NoProfile)
        ));
    }

    #[test]
    fn prepare_creates_and_checks_the_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let p = AgentPaths::new(tmp.path().join("data").join("machine"));
        prepare(&p, Some(&tmp.path().join("data"))).unwrap();
        assert!(p.dir().is_dir());
        assert!(!p.dir().join(".write-test").exists());
    }
}
