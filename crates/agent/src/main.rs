//! Rapport agent (controlled side), `docs/stage2-agent-design.md`.
//!
//! Stage 2 runs as the signed-in user: it registers with the signaling
//! server, stays online, serves incoming sessions and shows a tray icon and
//! the "being controlled" indicator (design §8).
//! Builds with `--features dev-lan` keep the stage 1 LAN mode as the
//! default; `rapport-agent signal ...` runs the signaling mode there.
//! Builds with `--features dev-setup` add `rapport-agent dev-setup ...` to
//! set the password and TOTP.
//! Stage 3 makes the agent a system service.
//!
//! Release builds on Windows have no console window (design §8.3); start
//! with `--console` to see the log there as well.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod audit;
mod auth_store;
mod autostart;
mod config;
mod controllers;
#[cfg(feature = "dev-setup")]
mod dev_setup;
// Design §10 decision 3: the developer commands never ship (security
// review L5). Release builds with the feature do not compile.
#[cfg(all(feature = "dev-setup", not(debug_assertions)))]
compile_error!("the dev-setup feature is for debug builds only");
mod identity;
mod invite;
mod ipc;
#[cfg(all(windows, feature = "dev-lan"))]
mod lan;
// Built everywhere so its tests run on every platform. Only Windows has a
// frame source so far (AGENTS.md §2), so elsewhere it is used by tests only.
#[cfg_attr(not(windows), allow(dead_code))]
mod media;
mod migrate;
mod paths;
mod process;
mod router;
mod run;
mod sessions;
mod settings;
// The texts are tested everywhere; only the Windows shell shows them yet.
#[cfg_attr(not(windows), allow(dead_code))]
mod shell;
mod signal;
mod state;
#[cfg(windows)]
mod ui;

#[cfg(test)]
mod controller_tests;
#[cfg(test)]
mod session_tests;
#[cfg(test)]
mod tests;

use rapport_keystore::data_dir::Role;
use rapport_keystore::logging::LogFiles;
use tracing_subscriber::prelude::*;

/// Shows the log on a console too (release builds have none by default).
const CONSOLE_FLAG: &str = "--console";

fn version_line() -> String {
    format!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
}

/// Gives a windowless (release) process a console: the one it was started
/// from, or a new one.
#[cfg(windows)]
fn attach_console() {
    use windows_sys::Win32::System::Console::{ATTACH_PARENT_PROCESS, AllocConsole, AttachConsole};
    // SAFETY: plain Win32 calls without pointers.
    unsafe {
        if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
            AllocConsole();
        }
    }
}

/// Starts logging: to the daily files once their directory is known, and
/// to the console when there is one.
fn init_logging(console: bool) -> LogFiles {
    let files = LogFiles::new(Role::Agent);
    // Library logs (webrtc-rs ICE probing unreachable virtual adapters, for
    // example) are hidden by default; RUST_LOG overrides, e.g. RUST_LOG=debug.
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("off,rapport_agent=info"));
    let to_file = tracing_subscriber::fmt::layer()
        .with_target(false)
        .with_ansi(false)
        .with_writer(files.clone());
    let to_console = console.then(|| tracing_subscriber::fmt::layer().with_target(false));
    tracing_subscriber::registry()
        .with(filter)
        .with(to_file)
        .with(to_console)
        .init();
    files
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let console_asked = args.iter().any(|a| a == CONSOLE_FLAG);
    args.retain(|a| a != CONSOLE_FLAG);
    // Debug builds and other platforms always have their console.
    let console = console_asked || cfg!(debug_assertions) || !cfg!(windows);
    #[cfg(windows)]
    if console_asked && !cfg!(debug_assertions) {
        attach_console();
    }
    let logs = init_logging(console);
    tracing::info!("{}", version_line());
    process::init();

    #[cfg(feature = "dev-setup")]
    if let Some((first, rest)) = args.split_first()
        && first == "dev-setup"
    {
        if let Err(e) = dev_setup::run(rest) {
            tracing::error!("{e}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(all(windows, feature = "dev-lan"))]
    let result = match args.split_first() {
        Some((first, rest)) if first == "signal" => run::run(rest, &logs),
        _ => lan::run(args),
    };
    #[cfg(not(all(windows, feature = "dev-lan")))]
    let result = run::run(&args, &logs);

    if let Err(e) = result {
        tracing::error!("{e}");
        run::show_start_error(&e.to_string());
        std::process::exit(1);
    }
}

#[cfg(test)]
mod version_tests {
    #[test]
    fn version_line_names_the_package() {
        assert!(super::version_line().starts_with("rapport-"));
    }
}
