//! The agent's main loop (`docs/stage2-agent-design.md` §2): load the local
//! state, stay online at the signaling server and route what arrives.
//!
//! Sessions are not served yet (task 2.4 step 4): every incoming
//! `ConnectRequest` is answered with a `ConnectReject` so the controller
//! does not wait for a timeout.

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use prost::Message as _;
use rapport_crypto::IdentityKey;
use rapport_keystore::FileStore;
use rapport_protocol::v1::{
    ConnectReject, ConnectRequest, ErrorCode, PeerEnvelope, Platform, VersionInfo, peer_envelope,
    signal_message::Body,
};
use rapport_protocol::{MAX_MESSAGE_BYTES, PROTOCOL_MAJOR, PROTOCOL_MINOR};
use tokio::sync::mpsc;

use crate::config::AgentConfig;
use crate::paths::AgentPaths;
use crate::router::{Route, Router};
use crate::signal::{self, ClientConfig, DeviceIdStore, SignalEvent, SignalHandle, Timing};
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
    let store = FileStore::for_current_user(paths.secrets_dir())?;
    let key = crate::identity::load_or_create(&store)?;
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
    rt.block_on(serve(client, Arc::new(key), Arc::new(state), async {
        let _ = tokio::signal::ctrl_c().await;
    }));
    Ok(())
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
    shutdown: impl Future<Output = ()>,
) {
    let (ev_tx, mut ev_rx) = mpsc::channel(EVENT_QUEUE);
    let (signal, _task) = signal::spawn(cfg, key, ids, ev_tx);
    let router = Router::default();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => {
                tracing::info!("shutting down");
                return;
            }
            ev = ev_rx.recv() => match ev {
                Some(ev) => on_event(&signal, &router, ev),
                None => return,
            },
        }
    }
}

fn on_event(signal: &SignalHandle, router: &Router, ev: SignalEvent) {
    match ev {
        SignalEvent::Envelope(env) => match router.route(env) {
            Route::NewIncoming(env) => reject_incoming(signal, &env),
            Route::Incoming(_) | Route::Local(..) => {
                // No session is registered before step 4.
                tracing::debug!("message for a session that is not served yet");
            }
            Route::Drop(why) => tracing::debug!("dropped envelope: {why}"),
        },
        SignalEvent::TurnCredentials(t) => {
            tracing::debug!("TURN credentials for {:?}", router.owner(&t.session_id));
        }
        SignalEvent::SessionError(e) => {
            tracing::debug!(
                "session error {} for {:?}",
                e.code().as_str_name(),
                router.owner(&e.session_id)
            );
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

/// Answers a `ConnectRequest` while sessions are not served: protocol §6.2
/// step 1 (version), then "no usable authentication method".
fn reject_incoming(signal: &SignalHandle, env: &PeerEnvelope) {
    let Some(peer_envelope::Body::ConnectRequest(raw)) = &env.body else {
        return;
    };
    if raw.len() > MAX_MESSAGE_BYTES {
        return;
    }
    let Ok(req) = ConnectRequest::decode(raw.as_slice()) else {
        tracing::debug!("malformed ConnectRequest from {}", env.from_device_id);
        return;
    };
    let code = match &req.version {
        Some(v) if v.protocol_major == PROTOCOL_MAJOR => ErrorCode::AuthMethodUnavailable,
        _ => ErrorCode::ProtocolUnsupported,
    };
    tracing::info!(
        "connection request from {} refused: {}",
        env.from_device_id,
        code.as_str_name()
    );
    let reply = PeerEnvelope {
        session_id: env.session_id.clone(),
        to_device_id: env.from_device_id.clone(),
        body: Some(peer_envelope::Body::ConnectReject(ConnectReject {
            code: code.into(),
            retry_after_s: 0,
        })),
        ..Default::default()
    };
    if let Err(e) = signal.send(Body::Peer(reply)) {
        tracing::debug!("cannot answer the connection request: {e}");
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
