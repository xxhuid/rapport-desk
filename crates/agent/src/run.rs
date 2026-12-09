//! The agent's main loop (`docs/stage2-agent-design.md` §2): load the local
//! state, stay online at the signaling server and route what arrives.
//! Incoming sessions are served by [`Manager`].

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use rapport_crypto::IdentityKey;
use rapport_keystore::{FileStore, SecretStore};
use rapport_protocol::v1::{Platform, VersionInfo};
use rapport_protocol::{PROTOCOL_MAJOR, PROTOCOL_MINOR};
use tokio::sync::mpsc;

use crate::config::AgentConfig;
use crate::paths::AgentPaths;
use crate::sessions::hooks::{AllowAll, LogAudit, MemoryLimiter};
use crate::sessions::host::Host;
use crate::sessions::incoming::TransportOptions;
use crate::sessions::manager::{Deps, Manager};
use crate::signal::{self, ClientConfig, DeviceIdStore, SignalEvent, Timing};
use crate::state::AgentState;

type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const EVENT_QUEUE: usize = 256;

struct Options {
    data_dir: Option<PathBuf>,
}

fn options(args: &[String]) -> Res<Options> {
    let mut o = Options { data_dir: None };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--data-dir" => {
                o.data_dir = Some(it.next().ok_or("--data-dir needs a value")?.into());
            }
            other => return Err(format!("unknown argument {other}").into()),
        }
    }
    Ok(o)
}

pub fn run(args: &[String]) -> Res<()> {
    let opt = options(args)?;
    let paths = match opt.data_dir {
        Some(d) => AgentPaths::new(d),
        None => AgentPaths::for_current_user().ok_or("cannot find the user data directory")?,
    };
    let cfg = AgentConfig::load_or_create(&paths.config_file())?;
    let store: Arc<dyn SecretStore> = Arc::new(FileStore::for_current_user(paths.secrets_dir())?);
    crate::auth_store::use_lock_file(paths.totp_lock_file());
    let key = Arc::new(crate::identity::load_or_create(&*store)?);
    let state = AgentState::load(&paths.state_file(), &key.public_key().to_bytes())?;
    match state.device_id() {
        Some(id) => tracing::info!("device ID {id}"),
        None => tracing::info!("no device ID yet; registering on first connection"),
    }
    let client = ClientConfig {
        endpoints: cfg.endpoints()?,
        version: version_info(),
        locale: rapport_i18n::system_locale().to_owned(),
        timing: Timing::default(),
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let deps = Deps {
            key: key.clone(),
            store,
            version: version_info(),
            host: platform_host(),
            access: Arc::new(AllowAll),
            limiter: Arc::new(MemoryLimiter::default()),
            audit: Arc::new(LogAudit),
            transport: TransportOptions::default(),
        };
        serve(client, key, Arc::new(state), deps, async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await;
    });
    Ok(())
}

#[cfg(windows)]
fn platform_host() -> Option<Arc<Host>> {
    Some(Arc::new(crate::sessions::host::windows::host()))
}

/// Capture and input exist on Windows only so far (AGENTS.md §2).
#[cfg(not(windows))]
fn platform_host() -> Option<Arc<Host>> {
    None
}

pub fn version_info() -> VersionInfo {
    let platform = if cfg!(windows) {
        Platform::Windows
    } else if cfg!(target_os = "macos") {
        Platform::Macos
    } else {
        Platform::Linux
    };
    VersionInfo {
        protocol_major: PROTOCOL_MAJOR,
        protocol_minor: PROTOCOL_MINOR,
        client_version: env!("CARGO_PKG_VERSION").into(),
        platform: platform.into(),
        features: Vec::new(),
    }
}

/// Runs until `shutdown` completes or the signaling client stops for good.
pub async fn serve(
    cfg: ClientConfig,
    key: Arc<IdentityKey>,
    ids: Arc<dyn DeviceIdStore>,
    deps: Deps,
    shutdown: impl Future<Output = ()>,
) {
    let (ev_tx, mut ev_rx) = mpsc::channel(EVENT_QUEUE);
    let (signal, _task) = signal::spawn(cfg, key, ids, ev_tx);
    let mut manager = Manager::new(deps, signal);
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => {
                tracing::info!("shutting down");
                manager.shutdown().await;
                return;
            }
            ev = ev_rx.recv() => match ev {
                Some(ev) => on_event(&mut manager, ev),
                None => {
                    manager.shutdown().await;
                    return;
                }
            },
            Some(msg) = manager.next() => manager.on_session(msg),
        }
    }
}

fn on_event(manager: &mut Manager, ev: SignalEvent) {
    match ev {
        SignalEvent::Envelope(env) => manager.on_envelope(env),
        SignalEvent::TurnCredentials(t) => manager.on_turn(t),
        SignalEvent::SessionError(e) => {
            // The server could not deliver (the controller went offline);
            // the session's own timeouts end it.
            tracing::debug!("session error {}", e.code().as_str_name());
        }
        SignalEvent::Presence(p) => tracing::debug!("presence of {}: {}", p.device_id, p.online),
        SignalEvent::ClockSkew { seconds } => {
            tracing::warn!("system clock is off by {seconds} s; TOTP checks will fail");
        }
        SignalEvent::DeviceIdAssigned {
            previous,
            device_id,
        } => match previous {
            Some(old) => tracing::warn!("device ID changed from {old} to {device_id}"),
            None => tracing::info!("registered as device {device_id}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_parse() {
        assert!(options(&[]).unwrap().data_dir.is_none());
        let o = options(&["--data-dir".into(), "x".into()]).unwrap();
        assert_eq!(o.data_dir, Some(PathBuf::from("x")));
        assert!(options(&["--data-dir".into()]).is_err());
        assert!(options(&["--bogus".into()]).is_err());
    }

    #[test]
    fn version_matches_the_crate() {
        let v = version_info();
        assert_eq!(v.protocol_major, PROTOCOL_MAJOR);
        assert_eq!(v.client_version, env!("CARGO_PKG_VERSION"));
        assert_ne!(v.platform, 0);
    }
}
