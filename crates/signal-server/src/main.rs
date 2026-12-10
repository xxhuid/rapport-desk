//! `rapport-signal-server <config.toml>` runs the server;
//! `rapport-signal-server <config.toml> <command> ...` runs an admin
//! command against its database ([`rapport_signal_server::admin`]).
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use rapport_signal_server::admin;
use rapport_signal_server::config::{Config, FileConfig};
use rapport_signal_server::server;
use rapport_signal_server::store::{SqliteStore, Store};
use tracing_subscriber::EnvFilter;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(path) = args.first().map(PathBuf::from) else {
        anyhow::bail!("{}", admin::USAGE);
    };
    if args.len() > 1 {
        return run_admin(&path, &args[1..]);
    }
    serve(path)
}

fn run_admin(path: &std::path::Path, args: &[String]) -> anyhow::Result<()> {
    let file = FileConfig::read(path).with_context(|| format!("loading {}", path.display()))?;
    let store = SqliteStore::open(&file.database)
        .with_context(|| format!("opening {}", file.database.display()))?;
    let now_s = rapport_signal_server::conn::unix_now_s();
    admin::run(
        &store,
        args,
        now_s,
        &admin::os_user(),
        &mut std::io::stdout().lock(),
    )
    .map_err(anyhow::Error::msg)
}

#[tokio::main]
async fn serve(path: PathBuf) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_target(false)
        .init();
    tracing::info!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));

    let config = Config::load(&path).with_context(|| format!("loading {}", path.display()))?;
    let store: Arc<dyn Store> = Arc::new(
        SqliteStore::open(&config.database)
            .with_context(|| format!("opening {}", config.database.display()))?,
    );
    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("binding {}", config.listen))?;
    tracing::info!(
        listen = %config.listen,
        registration = ?config.registration,
        "serving"
    );
    server::serve(config, store, listener, async {
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("shutting down");
    })
    .await?;
    Ok(())
}
