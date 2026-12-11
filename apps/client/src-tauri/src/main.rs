//! Rapport desktop client (controller).
//!
//! Tauri 2 is only the UI shell: the remote screen is decoded in Rust and
//! drawn into a native child window that sits above the WebView, with the
//! toolbar's rectangle cut out of it (ADR 0002). The WebView never sees
//! video, keys, or the password after handing it over.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod controller;
#[cfg(all(windows, feature = "dev-lan"))]
mod dev_lan;
#[cfg(windows)]
mod keyboard;
// Used by `keyboard` (Windows); tested on every platform.
#[cfg_attr(not(windows), allow(dead_code))]
mod keyroute;
mod process;
#[cfg(windows)]
mod session;
mod unattended;
#[cfg(windows)]
mod video;

use rapport_keystore::data_dir::{self, DataDir, Role};
use rapport_keystore::logging::LogFiles;
use rapport_keystore::{FileStore, SecretStore};
use std::sync::Arc;
use tauri::{Emitter, Manager, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use tracing_subscriber::prelude::*;

/// Logs to the daily files once their directory is known, and to stderr
/// (seen in debug builds, which have a console).
fn init_logging() -> LogFiles {
    let files = LogFiles::new(Role::Client);
    // Library logs are hidden by default; RUST_LOG overrides.
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "off,rapport_client=info,rapport_controller=info".into());
    let to_file = tracing_subscriber::fmt::layer()
        .with_target(false)
        .with_ansi(false)
        .with_writer(files.clone());
    let to_console = tracing_subscriber::fmt::layer()
        .with_target(false)
        .with_writer(std::io::stderr);
    tracing_subscriber::registry()
        .with(filter)
        .with(to_file)
        .with(to_console)
        .init();
    files
}

/// The client's data directory (design decision 9), prepared and with
/// logging started in it. `None` when it cannot be used: the client still
/// runs, without saved keys (connecting then reports it).
fn open_data_dir(logs: &LogFiles) -> Option<DataDir> {
    let d = match data_dir::defaults(Role::Client) {
        Ok(d) => d,
        Err(e) => {
            tracing::error!("no data directory: {e}");
            return None;
        }
    };
    if let Err(e) = data_dir::prepare(&d.data, &d.restrict) {
        tracing::error!("data directory {} unusable: {e}", d.data.dir().display());
        return None;
    }
    if let Err(e) = logs.set_dir(&d.data.logs_dir()) {
        tracing::warn!("no log files: {e}");
    }
    tracing::info!(
        "rapport-client {} started; data in {}",
        env!("CARGO_PKG_VERSION"),
        d.data.dir().display()
    );
    Some(d.data)
}

fn open_store(data: Option<&DataDir>) -> Option<Arc<dyn SecretStore>> {
    match FileStore::for_current_user(data?.secrets_dir()) {
        Ok(s) => Some(Arc::new(s)),
        Err(e) => {
            tracing::warn!("no secret storage: {e}");
            None
        }
    }
}

/// Drops `WEBVIEW2_*` variables in an elevated client, before any thread
/// or WebView starts (see [`process::webview_overrides`]).
fn drop_webview_overrides(elevated: bool) -> Vec<String> {
    if !elevated {
        return Vec::new();
    }
    let names =
        process::webview_overrides(std::env::vars_os().filter_map(|(k, _)| k.into_string().ok()));
    for n in &names {
        // SAFETY: called first thing in `main`, while this is the only
        // thread, so nothing reads the environment concurrently.
        unsafe { std::env::remove_var(n) };
    }
    names
}

fn main() {
    let elevated = process::elevated();
    let dropped = drop_webview_overrides(elevated);
    process::init();
    let args: Vec<String> = std::env::args().collect();
    #[cfg(windows)]
    if args.get(1).map(String::as_str) == Some(keyboard::HELPER_ARG) {
        std::process::exit(keyboard::run_helper());
    }
    let logs = init_logging();
    if !dropped.is_empty() {
        tracing::warn!("security: elevated; ignoring {}", dropped.join(", "));
    }
    // Restarted elevated: the old instance must be gone before this one
    // takes the single-instance lock.
    unattended::elevate::wait_for_parent(&args);
    let data = open_data_dir(&logs);
    let store = open_store(data.as_ref());
    let client = commands::Client::new(
        controller::Controller::new(store),
        unattended::page_from_args(&args),
    );

    let result = tauri::Builder::default()
        // First, so a second start exits before doing anything else.
        .plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.unminimize();
                let _ = w.set_focus();
            }
            if let Some(page) = unattended::page_from_args(&argv) {
                let _ = app.emit(unattended::PAGE_EVENT, page);
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .manage(client)
        .setup(move |app| {
            let mut main = WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
                .title("Rapport")
                .inner_size(1280.0, 800.0)
                .min_inner_size(640.0, 400.0)
                .center();
            // WebView2's cache next to the other data (design decision 9);
            // an elevated client must not share it with a normal one.
            if let Some(d) = &data {
                let name = if elevated {
                    "webview-elevated"
                } else {
                    "webview"
                };
                main = main.data_directory(d.dir().join(name));
            }
            main.build()?;
            controller::start(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::connect,
            commands::confirm_identity,
            commands::cancel_identity,
            commands::cancel_connect,
            commands::agent_status,
            commands::known_devices,
            commands::regenerate_key,
            commands::build_info,
            commands::connect_lan,
            commands::disconnect,
            commands::set_overlay,
            commands::focus_video,
            commands::set_quality,
            unattended::auth_settings,
            unattended::set_password,
            unattended::totp_begin,
            unattended::totp_confirm,
            unattended::totp_cancel,
            unattended::totp_disable,
            unattended::regenerate_recovery_codes,
            unattended::set_invite_code,
            unattended::save_recovery_codes,
            unattended::initial_page,
            unattended::restart_elevated,
        ])
        .on_window_event(|_window, event| {
            if matches!(
                event,
                WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. }
            ) {
                // Window events arrive on the main (UI) thread.
                #[cfg(windows)]
                video::fit_to_parent();
            }
            #[cfg(windows)]
            if matches!(event, WindowEvent::Focused(true)) {
                video::window_focused();
            }
        })
        .run(tauri::generate_context!());
    if let Err(e) = result {
        tracing::error!("tauri: {e}");
        std::process::exit(1);
    }
}
