//! Rapport desktop client (controller).
//!
//! Tauri 2 is only the UI shell: the remote screen is decoded in Rust and
//! drawn into a native child window that sits above the WebView, with the
//! toolbar's rectangle cut out of it (ADR 0002). The WebView never sees
//! video, passwords or keys.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
#[cfg(all(windows, feature = "dev-lan"))]
mod dev_lan;
#[cfg(all(windows, feature = "dev-lan"))]
mod keyboard;
// Used by `keyboard` (Windows, dev-lan); tested on every platform.
#[cfg_attr(not(all(windows, feature = "dev-lan")), allow(dead_code))]
mod keyroute;
mod process;
#[cfg(all(windows, feature = "dev-lan"))]
mod session;
#[cfg(all(windows, feature = "dev-lan"))]
mod video;

use tauri::WindowEvent;

fn main() {
    process::init();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "off,rapport_client=info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    #[cfg(all(windows, feature = "dev-lan"))]
    if std::env::args().nth(1).as_deref() == Some(keyboard::HELPER_ARG) {
        std::process::exit(keyboard::run_helper());
    }

    let result = tauri::Builder::default()
        .manage(commands::Client::default())
        .invoke_handler(tauri::generate_handler![
            commands::connect,
            commands::disconnect,
            commands::set_overlay,
            commands::focus_video,
            commands::set_quality,
        ])
        .on_window_event(|_window, event| {
            if matches!(
                event,
                WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. }
            ) {
                // Window events arrive on the main (UI) thread.
                #[cfg(all(windows, feature = "dev-lan"))]
                video::fit_to_parent();
            }
            #[cfg(all(windows, feature = "dev-lan"))]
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
