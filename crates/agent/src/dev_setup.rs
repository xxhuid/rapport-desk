//! `rapport-agent dev-setup ...`: developer commands to set the agent's
//! password and TOTP before the client's settings page exists
//! (`docs/stage2-agent-design.md` §9, step 2). Only in builds with the
//! `dev-setup` feature, never in release builds; the text is for developers
//! and therefore not localized.
//!
//! Stop the agent before `totp on` / `totp off`: the agent's TOTP lock only
//! covers its own process, so a check running at the same moment could
//! write the old record back (security re-review R1). Step 4 moves these
//! changes into the agent process.
//!
//! ```text
//! rapport-agent dev-setup password  [--data-dir DIR]
//! rapport-agent dev-setup totp on   [--data-dir DIR]
//! rapport-agent dev-setup totp off  [--data-dir DIR]
//! rapport-agent dev-setup show      [--data-dir DIR]
//! ```

use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;

use rapport_crypto::opaque::MAX_PASSWORD_LEN;
use rapport_keystore::{FileStore, SecretStore};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::auth_store;
use crate::paths::AgentPaths;
use crate::signal::DeviceIdStore;
use crate::state::AgentState;

type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Shorter passwords are refused here; the stage 4 settings page applies the
/// real policy (`security.md` §4.2).
const MIN_PASSWORD_LEN: usize = 12;

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Password,
    TotpOn,
    TotpOff,
    Show,
}

fn parse(args: &[String]) -> Res<(Command, Option<PathBuf>)> {
    let mut words = Vec::new();
    let mut data_dir = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--data-dir" {
            data_dir = Some(it.next().ok_or("--data-dir needs a value")?.into());
        } else {
            words.push(a.as_str());
        }
    }
    let cmd = match words.as_slice() {
        ["password"] => Command::Password,
        ["totp", "on"] => Command::TotpOn,
        ["totp", "off"] => Command::TotpOff,
        ["show"] => Command::Show,
        _ => {
            return Err(
                "usage: dev-setup password | totp on | totp off | show [--data-dir DIR]".into(),
            );
        }
    };
    Ok((cmd, data_dir))
}

pub fn run(args: &[String]) -> Res<()> {
    let (cmd, data_dir) = parse(args)?;
    let paths = match data_dir {
        Some(d) => AgentPaths::new(d),
        None => AgentPaths::for_current_user().ok_or("cannot find the user data directory")?,
    };
    let store: Arc<dyn SecretStore> = Arc::new(FileStore::for_current_user(paths.secrets_dir())?);
    let key = crate::identity::load_or_create(&*store)?;
    let agent_pk = key.public_key();
    match cmd {
        Command::Password => {
            let first = read_hidden("New password: ")?;
            let second = read_hidden("Repeat it: ")?;
            if !bool::from(first.as_bytes().ct_eq(second.as_bytes())) {
                return Err("the passwords differ".into());
            }
            let chars = first.chars().count();
            if chars < MIN_PASSWORD_LEN || first.len() > MAX_PASSWORD_LEN {
                return Err(
                    format!("use {MIN_PASSWORD_LEN} to {MAX_PASSWORD_LEN} characters").into(),
                );
            }
            println!("Deriving the password record (a few seconds)...");
            auth_store::set_password(&*store, first.as_bytes(), &agent_pk)?;
            println!("Password set. Restart the agent to use it.");
        }
        Command::TotpOn => {
            println!("Make sure the agent is not running (it could undo this change).");
            let state = AgentState::load(&paths.state_file(), &agent_pk.to_bytes())?;
            let account = state.device_id().unwrap_or_else(|| "agent".into());
            let (secret, codes) = auth_store::enable_totp(&*store)?;
            println!("Add this to your authenticator app (shown once, do not share):");
            println!("{}", secret.otpauth_uri("Rapport", &account).as_str());
            println!();
            println!("Recovery codes (each works once; keep them offline):");
            for c in &codes {
                println!("  {}", c.as_str());
            }
            println!("The agent asks for the code from the next connection on.");
        }
        Command::TotpOff => {
            println!("Make sure the agent is not running (it could undo this change).");
            auth_store::disable_totp(&*store)?;
            println!("TOTP turned off.");
        }
        Command::Show => {
            let state = AgentState::load(&paths.state_file(), &agent_pk.to_bytes())?;
            println!(
                "device ID:     {}",
                state
                    .device_id()
                    .as_deref()
                    .unwrap_or("(not registered yet)")
            );
            let password = auth_store::load_password(&*store, &agent_pk)?.is_some();
            println!(
                "password:      {}",
                if password { "set" } else { "not set" }
            );
            match auth_store::totp_status(&*store)? {
                Some(left) => println!("TOTP:          on, {left} recovery codes left"),
                None => println!("TOTP:          off"),
            }
        }
    }
    Ok(())
}

/// Reads one line from the console without echoing it.
fn read_hidden(prompt: &str) -> Res<Zeroizing<String>> {
    print!("{prompt}");
    std::io::stdout().flush()?;
    let _echo = console::EchoOff::new();
    let mut line = Zeroizing::new(String::new());
    std::io::stdin().read_line(&mut line)?;
    println!();
    let trimmed = line.trim_end_matches(['\r', '\n']).len();
    line.truncate(trimmed);
    Ok(line)
}

#[cfg(windows)]
mod console {
    use windows_sys::Win32::System::Console::{
        CONSOLE_MODE, ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE,
        SetConsoleMode,
    };

    /// Turns console echo off until dropped. Does nothing when stdin is not
    /// a console (input piped in).
    pub struct EchoOff(Option<(windows_sys::Win32::Foundation::HANDLE, CONSOLE_MODE)>);

    impl EchoOff {
        pub fn new() -> Self {
            // SAFETY: GetStdHandle has no preconditions; the handle is owned
            // by the process and must not be closed, which we never do.
            let h = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
            let mut mode: CONSOLE_MODE = 0;
            // SAFETY: `mode` is a valid out pointer; an invalid or non-console
            // handle makes the call fail, which we check.
            if h.is_null() || unsafe { GetConsoleMode(h, &mut mode) } == 0 {
                return Self(None);
            }
            // SAFETY: `h` is the console input handle checked above.
            if unsafe { SetConsoleMode(h, mode & !ENABLE_ECHO_INPUT) } == 0 {
                return Self(None);
            }
            Self(Some((h, mode)))
        }
    }

    impl Drop for EchoOff {
        fn drop(&mut self) {
            if let Some((h, mode)) = self.0 {
                // SAFETY: restores the mode read from the same handle.
                unsafe { SetConsoleMode(h, mode) };
            }
        }
    }
}

#[cfg(not(windows))]
mod console {
    /// Secrets need the Windows store for now, so other platforms stop at
    /// `FileStore::for_current_user` before anything is read.
    pub struct EchoOff;

    impl EchoOff {
        pub fn new() -> Self {
            Self
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn commands_parse() {
        assert_eq!(parse(&args("password")).unwrap().0, Command::Password);
        assert_eq!(parse(&args("totp on")).unwrap().0, Command::TotpOn);
        assert_eq!(parse(&args("totp off")).unwrap().0, Command::TotpOff);
        let (c, d) = parse(&args("show --data-dir x")).unwrap();
        assert_eq!(c, Command::Show);
        assert_eq!(d, Some(PathBuf::from("x")));
        assert!(parse(&args("")).is_err());
        assert!(parse(&args("totp")).is_err());
        assert!(parse(&args("password extra")).is_err());
        assert!(parse(&args("show --data-dir")).is_err());
    }
}
