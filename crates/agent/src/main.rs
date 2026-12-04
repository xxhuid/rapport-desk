//! Rapport agent (controlled side).
//!
//! Stage 1 only offers the LAN development mode (`--features dev-lan`):
//! pair with a controller by IP + one-time code, then stream the screen and
//! inject input. Stage 2 replaces it with signaling + PAKE; stage 3 makes
//! the agent a system service.

#[cfg(all(windows, feature = "dev-lan"))]
mod lan;
mod process;
// Used by the LAN mode; built everywhere so its tests run on every platform.
#[cfg_attr(not(all(windows, feature = "dev-lan")), allow(dead_code))]
mod quality;

fn version_line() -> String {
    format!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
}

fn main() {
    // Library logs (webrtc-rs ICE probing unreachable virtual adapters, for
    // example) are hidden by default; RUST_LOG overrides, e.g. RUST_LOG=debug.
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("off,rapport_agent=info"));
    tracing_subscriber::fmt()
        .with_target(false)
        .with_env_filter(filter)
        .init();
    tracing::info!("{}", version_line());
    process::init();

    #[cfg(all(windows, feature = "dev-lan"))]
    {
        if let Err(e) = lan::run(std::env::args().skip(1).collect()) {
            tracing::error!("{e}");
            std::process::exit(1);
        }
    }
    #[cfg(not(all(windows, feature = "dev-lan")))]
    tracing::warn!(
        "no connection mode in this build: stage 1 needs `--features dev-lan` on Windows"
    );
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_line_names_the_package() {
        assert!(super::version_line().starts_with("rapport-"));
    }
}
