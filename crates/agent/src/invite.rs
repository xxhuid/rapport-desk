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

    /// A code typed into the settings page (design 2.7 §2.3): used like
    /// `--invite`, before the one in `agent.toml`. Kept in memory only.
    pub fn give(&self, code: InviteCode) {
        *self.cli.lock().unwrap_or_else(|e| e.into_inner()) = Some(code);
    }

    /// Drops the command-line code if it is `code`; `true` if it was.
    fn forget_cli(&self, code: &InviteCode) -> bool {
        let mut cli = self.cli.lock().unwrap_or_else(|e| e.into_inner());
        if cli.as_ref() == Some(code) {
            *cli = None;
            true
        } else {
            false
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

    fn used(&self, code: &InviteCode) {
        self.forget_cli(code);
        match AgentConfig::clear_invite_code(&self.config, code) {
            Ok(()) => tracing::info!("registered; the invite code is used up and was removed"),
            Err(e) => tracing::warn!("cannot remove the used invite code: {e}"),
        }
    }

    fn rejected(&self, code: &InviteCode) {
        // Otherwise the refused `--invite` would hide a code added to
        // `agent.toml` until the agent restarts.
        if self.forget_cli(code) {
            tracing::warn!(
                "the --invite code was refused; using invite_code in {} instead",
                self.config.display()
            );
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
        // The command-line code was used: the file's code stays.
        src.used(cli.as_ref().unwrap());
        let file_code = src.invite_code().expect("from the file");
        assert_eq!(file_code.as_str(), "2222333344445555");
        src.used(&file_code);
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

    #[test]
    fn a_refused_command_line_code_gives_way_to_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        std::fs::write(&path, "invite_code = \"2222-3333-4444-5555\"\n").unwrap();
        let cli = InviteCode::parse("6666-7777-8888-9999").unwrap();
        let src = InviteFile::new(Some(cli.clone()), path);
        assert_eq!(src.invite_code().as_ref(), Some(&cli));
        // Refusing some other code changes nothing.
        src.rejected(&InviteCode::parse("AAAA-BBBB-CCCC-DDDD").unwrap());
        assert_eq!(src.invite_code().as_ref(), Some(&cli));
        src.rejected(&cli);
        assert_eq!(
            src.invite_code().map(|c| c.as_str().to_owned()),
            Some("2222333344445555".into())
        );
    }
}
