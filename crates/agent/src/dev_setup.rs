//! `rapport-agent dev-setup ...`: developer commands to set the agent's
//! password and TOTP before the client's settings page exists
//! (`docs/stage2-agent-design.md` §9, step 2). Only in builds with the
//! `dev-setup` feature, never in release builds; the text is for developers
//! and therefore not localized.
//!
//! `totp on` / `totp off` may run while the agent runs: both take the same
//! lock file around every TOTP change, so neither can write an old record
//! back over the other's (security re-review R1). The agent reads the
//! password and TOTP settings for every connection; no restart is needed.
//!
//! ```text
//! rapport-agent dev-setup password  [--data-dir DIR]
//! rapport-agent dev-setup totp on   [--data-dir DIR]
//! rapport-agent dev-setup totp off  [--data-dir DIR]
//! rapport-agent dev-setup show      [--data-dir DIR]
//! rapport-agent dev-setup ipc-status [--data-dir DIR] [--pipe NAME] [--no-check]
//! rapport-agent dev-setup ipc-squat  [--data-dir DIR] [--pipe NAME]
//! ```
//!
//! `ipc-status` connects to the running agent's local IPC like the
//! controller will (task 2.5) and prints what it gets; `--no-check` skips
//! checking which program serves the pipe, so the agent's own refusal can
//! be seen. `ipc-squat` holds the pipe name until Ctrl+C, to test how the
//! agent and the client react to an impostor (IPC design §7.4).

use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;

use rapport_crypto::password;
use rapport_keystore::{FileStore, SecretStore};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::auth_store;
use crate::signal::DeviceIdStore;
use crate::state::AgentState;

type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Password,
    TotpOn,
    TotpOff,
    Show,
    IpcStatus { pipe: Option<String>, check: bool },
    IpcSquat { pipe: Option<String> },
}

fn parse(args: &[String]) -> Res<(Command, Option<PathBuf>)> {
    let mut words = Vec::new();
    let mut data_dir = None;
    let mut pipe = None;
    let mut check = true;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--data-dir" => data_dir = Some(it.next().ok_or("--data-dir needs a value")?.into()),
            "--pipe" => pipe = Some(it.next().ok_or("--pipe needs a value")?.clone()),
            "--no-check" => check = false,
            _ => words.push(a.as_str()),
        }
    }
    let ipc_flags = pipe.is_some() || !check;
    let cmd = match words.as_slice() {
        ["password"] => Command::Password,
        ["totp", "on"] => Command::TotpOn,
        ["totp", "off"] => Command::TotpOff,
        ["show"] => Command::Show,
        ["ipc-status"] => Command::IpcStatus { pipe, check },
        ["ipc-squat"] => Command::IpcSquat { pipe },
        _ => {
            return Err("usage: dev-setup password | totp on | totp off | show \
                 | ipc-status [--pipe NAME] [--no-check] | ipc-squat [--pipe NAME] \
                 [--data-dir DIR]"
                .into());
        }
    };
    if !matches!(cmd, Command::IpcStatus { .. } | Command::IpcSquat { .. }) && ipc_flags {
        return Err("--pipe and --no-check are for ipc-status and ipc-squat".into());
    }
    Ok((cmd, data_dir))
}

pub fn run(args: &[String]) -> Res<()> {
    let (cmd, data_dir) = parse(args)?;
    match cmd {
        Command::IpcStatus { pipe, check } => {
            return ipc_status(pipe_name(pipe, data_dir.as_deref())?, check);
        }
        Command::IpcSquat { pipe } => return ipc_squat(pipe_name(pipe, data_dir.as_deref())?),
        _ => {}
    }
    let paths = crate::run::open_data_dir(data_dir)?;
    let store: Arc<dyn SecretStore> = Arc::new(FileStore::for_current_user(paths.secrets_dir())?);
    auth_store::use_lock_file(paths.totp_lock_file());
    let key = crate::identity::load_or_create(&*store)?;
    let agent_pk = key.public_key();
    match cmd {
        Command::Password => {
            let first = read_hidden("New password: ")?;
            let second = read_hidden("Repeat it: ")?;
            if !bool::from(first.as_bytes().ct_eq(second.as_bytes())) {
                return Err("the passwords differ".into());
            }
            // The same rules as the settings page (design 2.7 §6).
            let first = password::normalize(&first);
            let state = AgentState::load(&paths.state_file(), &agent_pk.to_bytes())?;
            if let Err(r) = password::check(&first, state.device_id().as_deref(), &[]) {
                return Err(match r {
                    password::Rejection::TooShort | password::Rejection::TooLong => format!(
                        "use {} to {} characters",
                        password::MIN_CHARS,
                        password::MAX_CHARS
                    ),
                    password::Rejection::ContainsDeviceId => {
                        "the password must not contain this device's ID".to_owned()
                    }
                    password::Rejection::TooWeak { warning, .. } => format!(
                        "too easy to guess{}; try a few unrelated words",
                        warning.map(|w| format!(" ({w})")).unwrap_or_default()
                    ),
                }
                .into());
            }
            println!("Deriving the password record (a few seconds)...");
            auth_store::set_password(&*store, first.as_bytes(), &agent_pk)?;
            println!("Password set. It applies from the next connection on.");
        }
        Command::TotpOn => {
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
            auth_store::disable_totp(&*store)?;
            println!("TOTP turned off.");
        }
        Command::IpcStatus { .. } | Command::IpcSquat { .. } => {}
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

/// `--pipe`, or the pipe the agent for this user (and data directory)
/// listens on. The data directory is not opened: the agent has it.
fn pipe_name(pipe: Option<String>, data_dir: Option<&std::path::Path>) -> Res<String> {
    match pipe {
        Some(p) => Ok(p),
        None => Ok(rapport_ipc::name::pipe_name(
            &rapport_ipc::pipe::current_user_sid()?,
            data_dir,
        )),
    }
}

fn runtime() -> Res<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?)
}

fn ipc_status(name: String, check: bool) -> Res<()> {
    use rapport_ipc::{ExpectedPeer, PeerCheck, PeerInfo};
    use rapport_protocol::v1::{GetStatus, ipc_message::Body};

    struct Anyone;
    impl PeerCheck for Anyone {
        fn check(&self, _: &PeerInfo) -> Result<(), String> {
            Ok(())
        }
    }
    println!("pipe:          {name}");
    runtime()?.block_on(async {
        let agent_check: Box<dyn PeerCheck> = if check {
            Box::new(ExpectedPeer::sibling(
                &rapport_ipc::peer::agent_exe_name(),
                vec![rapport_ipc::pipe::current_user_sid()?],
            )?)
        } else {
            println!("(not checking which program serves the pipe)");
            Box::new(Anyone)
        };
        let (client, _events) =
            rapport_ipc::client::connect(&name, &*agent_check, crate::run::version_info()).await?;
        let tier = client.welcome().tier().as_str_name();
        println!("tier:          {tier}");
        match client.request(Body::GetStatus(GetStatus {})).await? {
            Body::Status(s) => {
                println!("signaling:     {}", s.signal().as_str_name());
                println!("device ID:     {}", s.device_id);
                if s.offline_reason != 0 {
                    println!("offline:       {}", s.offline_reason().as_str_name());
                }
                println!("sessions:      {}", s.sessions.len());
                for x in &s.sessions {
                    println!(
                        "  from {} since {} input {}",
                        x.controller_device_id, x.started_at_s, x.has_input
                    );
                }
            }
            other => println!("unexpected reply {other:?}"),
        }
        Ok(())
    })
}

fn ipc_squat(name: String) -> Res<()> {
    runtime()?.block_on(async {
        let mut listener = rapport_ipc::pipe::PipeListener::bind(&name)?;
        println!("holding {name}; start the agent now. Ctrl+C to stop.");
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => return Ok(()),
                r = listener.accept() => {
                    let (_stream, peer) = r?;
                    println!("a client connected: {peer:?}; closing it");
                }
            }
        }
    })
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
        assert_eq!(
            parse(&args("ipc-status")).unwrap().0,
            Command::IpcStatus {
                pipe: None,
                check: true
            }
        );
        assert_eq!(
            parse(&args("ipc-status --pipe p --no-check")).unwrap().0,
            Command::IpcStatus {
                pipe: Some("p".into()),
                check: false
            }
        );
        assert_eq!(
            parse(&args("ipc-squat --pipe p")).unwrap().0,
            Command::IpcSquat {
                pipe: Some("p".into())
            }
        );
        assert!(parse(&args("show --pipe p")).is_err());
        assert!(parse(&args("ipc-status --pipe")).is_err());
    }
}
