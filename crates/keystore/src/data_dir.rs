//! Where Rapport keeps its files (`docs/stage2-agent-design.md` §4.1,
//! `docs/stage2-client-design.md` §4.1, `docs/security.md` §5.3.1).
//!
//! [`DataDir`] is a data directory; every file of that role sits under it.
//! The agent and the controller follow the same rules and differ only in
//! the directory ([`Role`]).
//!
//! Defaults:
//! * **Windows release builds**: under `<program directory>\data\`, found
//!   from the program's own path, not the working directory: `machine\`
//!   for the agent, `users\<SID>\` for the controller (one per OS user).
//!   Data follows the installation: installed on D:, nothing lands on C:.
//!   If the directory cannot be written, the program stops and asks for
//!   `--data-dir`; it never falls back to C:.
//! * **Windows debug builds**: `%LOCALAPPDATA%\Rapport\<role>\` (a debug
//!   binary lives in `target\debug\`, and `cargo clean` would delete the
//!   identity with it).
//! * **macOS / Linux**: the user's data directory, until their installers
//!   exist (stage 3).
//!
//! Agent release builds used `%LOCALAPPDATA%\Rapport\agent\` before
//! stage 2 step 5; that is the legacy location the agent moves data from.

use std::path::{Path, PathBuf};

use thiserror::Error;

/// Whose data directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The controlled-side agent: one directory per computer.
    Agent,
    /// The controller (desktop client): one directory per OS user.
    Client,
}

impl Role {
    /// Directory name in debug builds and on other platforms; also the
    /// log file prefix (`agent-2026-12-10.log`).
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Agent => "agent",
            Role::Client => "client",
        }
    }
}

/// A data directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataDir {
    dir: PathBuf,
}

impl DataDir {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Where the [`crate::FileStore`] keeps its files.
    pub fn secrets_dir(&self) -> PathBuf {
        self.dir.join("secrets")
    }

    /// Where [`crate::logging::LogFiles`] writes.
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
    #[error("cannot find the current user's SID: {0}")]
    UserSid(std::io::Error),
    #[error(
        "cannot write to {dir} ({source}); install Rapport in a writable folder or start it with --data-dir"
    )]
    NotWritable { dir: String, source: std::io::Error },
}

/// The default data directory and, if data may still sit in an older
/// default location, that location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Defaults {
    pub data: DataDir,
    /// Agent release builds only.
    pub legacy: Option<DataDir>,
    /// Directories to limit to this user and SYSTEM when they are created,
    /// outermost first (see [`prepare`]).
    pub restrict: Vec<PathBuf>,
}

/// The defaults for `role` on this build and computer.
pub fn defaults(role: Role) -> Result<Defaults, PathError> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe().map_err(PathError::Exe)?;
        let local = env_dir("LOCALAPPDATA");
        let release = !cfg!(debug_assertions);
        let sid = if release && role == Role::Client {
            Some(crate::acl::current_user_sid().map_err(PathError::UserSid)?)
        } else {
            None
        };
        choose_windows(role, &exe, local.as_deref(), sid.as_deref(), release)
    }
    #[cfg(not(windows))]
    {
        let root = user_root().ok_or(PathError::NoProfile)?;
        Ok(Defaults {
            data: DataDir::new(root.join(role.as_str())),
            legacy: None,
            restrict: Vec::new(),
        })
    }
}

/// The Windows rules, as a pure function for the tests. `sid` is needed
/// for the controller in release builds only.
#[cfg_attr(not(windows), allow(dead_code))]
fn choose_windows(
    role: Role,
    exe: &Path,
    local_app_data: Option<&Path>,
    sid: Option<&str>,
    release: bool,
) -> Result<Defaults, PathError> {
    let profile = local_app_data.map(|l| DataDir::new(l.join("Rapport").join(role.as_str())));
    if !release {
        let data = profile.ok_or(PathError::NoProfile)?;
        return Ok(Defaults {
            data,
            legacy: None,
            restrict: Vec::new(),
        });
    }
    let install = exe.parent().ok_or_else(|| {
        PathError::Exe(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "the program path has no directory",
        ))
    })?;
    let data_root = install.join("data");
    match role {
        Role::Agent => Ok(Defaults {
            data: DataDir::new(data_root.join("machine")),
            legacy: profile,
            restrict: vec![data_root],
        }),
        Role::Client => {
            let sid = sid.ok_or_else(|| {
                PathError::UserSid(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no SID given",
                ))
            })?;
            let dir = data_root.join("users").join(sid);
            Ok(Defaults {
                data: DataDir::new(&dir),
                legacy: None,
                // `data\` as the agent does it, then this user's own folder:
                // `users\` itself stays open so other users can add theirs
                // (stage 3: the service creates them).
                restrict: vec![data_root, dir],
            })
        }
    }
}

/// Creates the data directory if needed and checks that it can be written.
/// Each directory in `restrict` that is not there yet is created first and
/// limited to the current user and SYSTEM (new folders on D: let every
/// signed-in user change them). Existing ones are left as they are.
pub fn prepare(data: &DataDir, restrict: &[PathBuf]) -> Result<(), PathError> {
    let not_writable = |dir: &Path, source| PathError::NotWritable {
        dir: dir.display().to_string(),
        source,
    };
    for root in restrict {
        if !root.exists() {
            std::fs::create_dir_all(root).map_err(|e| not_writable(root, e))?;
            crate::acl::restrict_to_user_and_system(root).map_err(|e| not_writable(root, e))?;
        }
    }
    let dir = data.dir();
    std::fs::create_dir_all(dir).map_err(|e| not_writable(dir, e))?;
    // A directory can exist and still refuse new files (Program Files).
    let probe = dir.join(".write-test");
    std::fs::write(&probe, b"").map_err(|e| not_writable(dir, e))?;
    let _ = std::fs::remove_file(&probe);
    Ok(())
}

#[cfg_attr(not(windows), allow(dead_code))]
fn env_dir(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

#[cfg(target_os = "macos")]
fn user_root() -> Option<PathBuf> {
    env_dir("HOME").map(|p| p.join("Library/Application Support/Rapport"))
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn user_root() -> Option<PathBuf> {
    env_dir("XDG_DATA_HOME")
        .or_else(|| env_dir("HOME").map(|p| p.join(".local/share")))
        .map(|p| p.join("rapport"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: &str = "C:/Users/u/AppData/Local";
    const SID: &str = "S-1-5-21-1-2-3-1001";

    #[test]
    fn layout() {
        let p = DataDir::new("d");
        assert_eq!(p.secrets_dir(), Path::new("d").join("secrets"));
        assert_eq!(p.logs_dir(), Path::new("d").join("logs"));
        assert_eq!(Role::Agent.as_str(), "agent");
        assert_eq!(Role::Client.as_str(), "client");
    }

    #[test]
    fn agent_release_follows_the_program_directory() {
        let exe = Path::new("D:/Apps/Rapport/rapport-agent.exe");
        let local = Path::new(LOCAL);
        let d = choose_windows(Role::Agent, exe, Some(local), None, true).unwrap();
        let data = Path::new("D:/Apps/Rapport").join("data");
        assert_eq!(d.data.dir(), data.join("machine"));
        assert_eq!(d.restrict, vec![data]);
        assert_eq!(d.legacy.unwrap().dir(), local.join("Rapport").join("agent"));
        // No profile needed in release builds.
        let d = choose_windows(Role::Agent, exe, None, None, true).unwrap();
        assert!(d.legacy.is_none());
    }

    #[test]
    fn client_release_has_one_folder_per_user() {
        let exe = Path::new("D:/Apps/Rapport/rapport.exe");
        let d = choose_windows(Role::Client, exe, Some(Path::new(LOCAL)), Some(SID), true).unwrap();
        let data = Path::new("D:/Apps/Rapport").join("data");
        let mine = data.join("users").join(SID);
        assert_eq!(d.data.dir(), mine);
        assert_eq!(d.restrict, vec![data, mine]);
        assert!(d.legacy.is_none());
        assert!(matches!(
            choose_windows(Role::Client, exe, None, None, true),
            Err(PathError::UserSid(_))
        ));
    }

    #[test]
    fn debug_keeps_the_profile_directory() {
        let exe = Path::new("D:/src/target/debug/rapport-agent.exe");
        let local = Path::new(LOCAL);
        for role in [Role::Agent, Role::Client] {
            let d = choose_windows(role, exe, Some(local), None, false).unwrap();
            assert_eq!(d.data.dir(), local.join("Rapport").join(role.as_str()));
            assert!(d.legacy.is_none() && d.restrict.is_empty());
            assert!(matches!(
                choose_windows(role, exe, None, None, false),
                Err(PathError::NoProfile)
            ));
        }
    }

    #[test]
    fn prepare_creates_and_checks_the_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data");
        let mine = data.join("users").join("me");
        let p = DataDir::new(&mine);
        prepare(&p, &[data, mine.clone()]).unwrap();
        assert!(p.dir().is_dir());
        assert!(!p.dir().join(".write-test").exists());
        // Already there: left alone, still fine.
        prepare(&p, &[mine]).unwrap();
    }
}
