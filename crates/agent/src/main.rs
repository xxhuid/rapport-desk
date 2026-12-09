//! Rapport agent (controlled side), `docs/stage2-agent-design.md`.
//!
//! Stage 2 runs as the signed-in user: it registers with the signaling
//! server, stays online and (in later steps of task 2.4) serves sessions.
//! Builds with `--features dev-lan` keep the stage 1 LAN mode as the
//! default; `rapport-agent signal ...` runs the signaling mode there.
//! Builds with `--features dev-setup` add `rapport-agent dev-setup ...` to
//! set the password and TOTP.
//! Stage 3 makes the agent a system service.

// Partly used by `dev-setup` now; the session manager uses the rest from
// step 4 on.
#[allow(dead_code)]
mod auth_store;
mod config;
#[cfg(feature = "dev-setup")]
mod dev_setup;
// Design §10 decision 3: the developer commands never ship (security
// review L5). Release builds with the feature do not compile.
#[cfg(all(feature = "dev-setup", not(debug_assertions)))]
compile_error!("the dev-setup feature is for debug builds only");
mod identity;
#[cfg(all(windows, feature = "dev-lan"))]
mod lan;
// Used by the LAN mode now and by the session manager from step 4 on;
// built everywhere so its tests run on every platform.
#[cfg_attr(not(all(windows, feature = "dev-lan")), allow(dead_code))]
mod media;
mod paths;
mod process;
// Parts of the router and the signal client are used from step 2 on.
#[allow(dead_code)]
mod router;
mod run;
// Wired into the session manager in step 4; the LAN mode uses only part
// of the arbiter.
#[allow(dead_code)]
mod sessions;
#[allow(dead_code)]
mod signal;
mod state;

#[cfg(test)]
mod tests;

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

    let args: Vec<String> = std::env::args().skip(1).collect();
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
        Some((first, rest)) if first == "signal" => run::run(rest),
        _ => lan::run(args),
    };
    #[cfg(not(all(windows, feature = "dev-lan")))]
    let result = run::run(&args);

    if let Err(e) = result {
        tracing::error!("{e}");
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
