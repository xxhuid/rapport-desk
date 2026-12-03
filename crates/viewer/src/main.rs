//! Rapport development viewer (stage 1): connects to an agent on the LAN by
//! IP + pairing code, shows the remote screen in a native window and sends
//! keyboard and mouse input. Replaced by `apps/client` in 1.7, which reuses
//! the native display code (ADR 0002).
//!
//! ```text
//! rapport-viewer <agent-host> <pairing-code> [--port 47600] [--view-only]
//! ```

#[cfg(not(all(windows, feature = "dev-lan")))]
fn main() {
    eprintln!("rapport-viewer needs Windows and `--features dev-lan` in stage 1");
}

#[cfg(all(windows, feature = "dev-lan"))]
mod ui;

#[cfg(all(windows, feature = "dev-lan"))]
fn main() {
    if let Err(e) = ui::run(std::env::args().skip(1).collect()) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
