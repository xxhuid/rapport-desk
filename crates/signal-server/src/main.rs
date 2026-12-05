//! `rapport-signal-server <config.toml>`
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use rapport_signal_server::config::Config;
use rapport_signal_server::server;
use rapport_signal_server::store::{SqliteStore, Store};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_target(false)
        .init();
    tracing::info!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));

    let path: PathBuf = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .context("usage: rapport-signal-server <config.toml>")?;
    let config = Config::load(&path).with_context(|| format!("loading {}", path.display()))?;
    let store: Arc<dyn Store> = Arc::new(
        SqliteStore::open(&config.database)
            .with_context(|| format!("opening {}", config.database.display()))?,
    );
    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("binding {}", config.listen))?;
    tracing::info!(listen = %config.listen, "serving");
    server::serve(config, store, listener, async {
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("shutting down");
    })
    .await?;
    Ok(())
}
