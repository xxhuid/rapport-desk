//! The invite code for this computer's first registration (ADR 0004):
//! `--invite` on the command line, else `invite_code` in `agent.toml`, read
//! again before each registration so a code written into the file later
//! (also remotely, for the unattended computer) is picked up. Once used it
//! is forgotten and removed from the file. Never logged.

use std::path::PathBuf;
use std::sync::Mutex;

use rapport_protocol::invite::InviteCode;

use crate::config::AgentConfig;
use crate::signal::InviteSource;

#[derive(Debug)]
pub struct InviteFile {
    cli: Mutex<Option<InviteCode>>,
    config: PathBuf,
    /// The last problem reported, so it is logged once, not every poll.
    reported: Mutex<Option<String>>,
}

impl InviteFile {
    pub fn new(cli: Option<InviteCode>, config: PathBuf) -> Self {
        Self {
            cli: Mutex::new(cli),
            config,
            reported: Mutex::new(None),
        }
    }

    fn report(&self, problem: Option<String>) {
        let mut last = self.reported.lock().unwrap_or_else(|e| e.into_inner());
        if *last != problem {
            if let Some(p) = &problem {
                tracing::warn!("{}: {p}", self.config.display());
            }
            *last = problem;
        }
    }
}

impl InviteSource for InviteFile {
    fn invite_code(&self) -> Option<InviteCode> {
        if let Some(c) = self.cli.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            return Some(c);
        }
        match AgentConfig::read_invite_code(&self.config) {
            Ok(code) => {
                self.report(None);
                code
            }
            Err(e) => {
                self.report(Some(e));
                None
            }
        }
    }

    fn used(&self) {
        self.cli.lock().unwrap_or_else(|e| e.into_inner()).take();
        match AgentConfig::clear_invite_code(&self.config) {
            Ok(()) => tracing::info!("registered; the invite code is used up and was removed"),
            Err(e) => tracing::warn!("cannot remove the used invite code: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line_first_then_file_and_both_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        std::fs::write(&path, "invite_code = \"2222-3333-4444-5555\"\n").unwrap();
        let cli = InviteCode::parse("6666-7777-8888-9999");
        let src = InviteFile::new(cli.clone(), path.clone());
        assert_eq!(src.invite_code(), cli);
        src.used();
        assert_eq!(src.invite_code(), None);
        assert!(!std::fs::read_to_string(&path).unwrap().contains("2222"));

        // A code written into the file afterwards is found.
        std::fs::write(&path, "invite_code = \"2222-3333-4444-5555\"\n").unwrap();
        assert_eq!(
            src.invite_code().map(|c| c.as_str().to_owned()),
            Some("2222333344445555".into())
        );
        // A malformed one is not sent.
        std::fs::write(&path, "invite_code = \"nope\"\n").unwrap();
        assert_eq!(src.invite_code(), None);
    }
}
