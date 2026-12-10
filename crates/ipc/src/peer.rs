//! Who is on the other end of the pipe, and whether it is the program we
//! expect (design §2.3).
//!
//! Stage 2: the agent runs as the signed-in user, so "the expected program
//! of the same user" keeps out other users; it cannot keep out other
//! programs of the same user, which could read that user's secrets anyway
//! (design §1). Stage 3 adds an admin-only install folder and signatures.

use std::path::{Path, PathBuf};

/// The other process, taken from the pipe handle when the connection was
/// made: later reuse of its process ID does not matter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    pub pid: u32,
    pub exe: PathBuf,
    pub user_sid: String,
    /// The Windows session (not a Rapport session) the process runs in.
    pub session_id: u32,
}

/// Decides whether to talk to a peer. `Err` explains why not, for the log
/// (paths and process IDs only, nothing secret).
pub trait PeerCheck: Send + Sync {
    fn check(&self, peer: &PeerInfo) -> Result<(), String>;
}

pub const SYSTEM_SID: &str = "S-1-5-18";

pub fn client_exe_name() -> String {
    format!("rapport-client{}", std::env::consts::EXE_SUFFIX)
}

pub fn agent_exe_name() -> String {
    format!("rapport-agent{}", std::env::consts::EXE_SUFFIX)
}

/// A given program run by one of the given users.
#[derive(Debug, Clone)]
pub struct ExpectedPeer {
    exe: PathBuf,
    users: Vec<String>,
}

impl ExpectedPeer {
    pub fn new(exe: PathBuf, users: Vec<String>) -> Self {
        Self { exe, users }
    }

    /// `file_name` in the running program's own folder: the agent and the
    /// client are installed side by side.
    pub fn sibling(file_name: &str, users: Vec<String>) -> std::io::Result<Self> {
        let me = std::env::current_exe()?;
        Ok(Self::new(me.with_file_name(file_name), users))
    }
}

impl PeerCheck for ExpectedPeer {
    fn check(&self, peer: &PeerInfo) -> Result<(), String> {
        if !self
            .users
            .iter()
            .any(|u| u.eq_ignore_ascii_case(&peer.user_sid))
        {
            return Err(format!(
                "process {} runs as {}, not as an allowed user",
                peer.pid, peer.user_sid
            ));
        }
        if !same_file(&self.exe, &peer.exe) {
            return Err(format!(
                "process {} is {}, not {}",
                peer.pid,
                peer.exe.display(),
                self.exe.display()
            ));
        }
        Ok(())
    }
}

/// Both paths name the same existing file (links and short names
/// resolved). A path that cannot be resolved never matches.
fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) if cfg!(windows) => {
            a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
        }
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(exe: PathBuf, user: &str) -> PeerInfo {
        PeerInfo {
            pid: 42,
            exe,
            user_sid: user.into(),
            session_id: 1,
        }
    }

    #[test]
    fn only_the_expected_program_of_an_allowed_user_passes() {
        let tmp = tempfile::tempdir().unwrap();
        let exe = tmp.path().join("rapport-client.exe");
        let copy = tmp.path().join("other").join("rapport-client.exe");
        std::fs::write(&exe, b"x").unwrap();
        std::fs::create_dir(copy.parent().unwrap()).unwrap();
        std::fs::write(&copy, b"x").unwrap();
        let check = ExpectedPeer::new(exe.clone(), vec!["S-1-5-21-9".into(), SYSTEM_SID.into()]);

        assert_eq!(check.check(&peer(exe.clone(), "S-1-5-21-9")), Ok(()));
        assert_eq!(check.check(&peer(exe.clone(), "s-1-5-18")), Ok(()));
        // The same program run by someone else, or a copy elsewhere.
        assert!(check.check(&peer(exe.clone(), "S-1-5-21-10")).is_err());
        assert!(check.check(&peer(copy, "S-1-5-21-9")).is_err());
        // A path that does not exist never matches, not even itself.
        let gone = tmp.path().join("gone.exe");
        let check_gone = ExpectedPeer::new(gone.clone(), vec!["S-1-5-21-9".into()]);
        assert!(check_gone.check(&peer(gone, "S-1-5-21-9")).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn path_case_does_not_matter_on_windows() {
        let tmp = tempfile::tempdir().unwrap();
        let exe = tmp.path().join("rapport-client.exe");
        std::fs::write(&exe, b"x").unwrap();
        let upper = PathBuf::from(exe.to_string_lossy().to_uppercase());
        let check = ExpectedPeer::new(exe, vec!["S-1-5-21-9".into()]);
        assert_eq!(check.check(&peer(upper, "S-1-5-21-9")), Ok(()));
    }

    #[test]
    fn sibling_is_next_to_this_program() {
        let check = ExpectedPeer::sibling(&client_exe_name(), vec![]).unwrap();
        let me = std::env::current_exe().unwrap();
        assert_eq!(check.exe.parent(), me.parent());
        assert!(check.exe.ends_with(client_exe_name()));
    }
}
