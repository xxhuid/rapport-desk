//! Connecting through the agent on this computer
//! (`docs/stage2-client-design.md` §5–§7): the link to the agent and its
//! status for the home page, the controller key and address book, and
//! connection attempts with their cancel and identity confirmation.
//!
//! The password and code stay here, in wiped types; the web UI hands them
//! over once and only gets reason codes back.

use crate::commands::{Client, Failure, IdentityPrompt, Reason, internal};
use rapport_controller::{
    AgentLink, BookStore, ConnectError, ConnectOptions, ConnectParams, Password, SecondFactorCode,
    Stage, key_fingerprint,
};
use rapport_crypto::IdentityKey;
use rapport_ipc::IpcError;
use rapport_keystore::SecretStore;
use rapport_protocol::device_id::DeviceId;
use rapport_protocol::v1::{AgentStatus, ErrorCode, Platform, SignalState, VersionInfo};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};

/// UI event ([`UiStatus`]): the agent's status changed.
pub const STATUS_EVENT: &str = "agent-status";
/// UI event ([`Progress`]) during a connection attempt.
pub const PROGRESS_EVENT: &str = "connect-progress";
/// How long a changed key waits for the user (design §6.3); then the kept
/// password is wiped.
const CONFIRM_WINDOW: Duration = Duration::from_secs(60);

/// What the home page shows about this computer (design §7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiState {
    /// The client just started.
    Starting,
    /// No agent answers on the pipe.
    NotRunning,
    /// Something other than our agent serves the pipe.
    Untrusted,
    /// No local IPC on this platform yet.
    Unsupported,
    Connecting,
    Online,
    Offline,
}

impl UiState {
    #[cfg(test)]
    pub const ALL_CODES: [&'static str; 7] = [
        "starting",
        "not-running",
        "untrusted",
        "unsupported",
        "connecting",
        "online",
        "offline",
    ];

    pub fn code(self) -> &'static str {
        match self {
            UiState::Starting => "starting",
            UiState::NotRunning => "not-running",
            UiState::Untrusted => "untrusted",
            UiState::Unsupported => "unsupported",
            UiState::Connecting => "connecting",
            UiState::Online => "online",
            UiState::Offline => "offline",
        }
    }
}

/// Why the agent is offline (`agent-offline-<code>`).
#[cfg(test)]
pub const OFFLINE_REASONS: [&str; 5] = [
    "device-revoked",
    "upgrade-required",
    "invite-required",
    "invite-invalid",
    "other",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UiStatus {
    /// `agent-state-<state>`.
    pub state: &'static str,
    /// This computer's ID as digits, once registered.
    pub device_id: Option<String>,
    /// `agent-offline-<reason>` while offline for a known reason.
    pub offline_reason: Option<&'static str>,
}

impl UiStatus {
    fn only(state: UiState) -> Self {
        Self {
            state: state.code(),
            device_id: None,
            offline_reason: None,
        }
    }

    fn from_agent(s: &AgentStatus) -> Self {
        let state = match s.signal() {
            SignalState::Online => UiState::Online,
            SignalState::Offline => UiState::Offline,
            SignalState::Connecting | SignalState::Unspecified => UiState::Connecting,
        };
        let offline_reason = (state == UiState::Offline && s.offline_reason != 0).then(|| match s
            .offline_reason()
        {
            ErrorCode::DeviceRevoked => "device-revoked",
            ErrorCode::UpgradeRequired => "upgrade-required",
            ErrorCode::InviteRequired => "invite-required",
            ErrorCode::InviteInvalid => "invite-invalid",
            _ => "other",
        });
        Self {
            state: state.code(),
            device_id: DeviceId::parse(&s.device_id)
                .ok()
                .map(|d| d.as_str().to_owned()),
            offline_reason,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Progress {
    pub attempt: String,
    /// `contacting`, `authenticating` or `connecting`.
    pub stage: &'static str,
}

/// A device from the address book, for the device ID suggestions.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KnownDevice {
    pub device_id: String,
    /// The last login used a second factor: open the code field.
    pub totp: bool,
    pub last_connected_at_s: u64,
}

/// One connection attempt, kept whole while the user decides about a
/// changed key.
pub struct Attempt {
    pub id: String,
    pub target: DeviceId,
    pub password: Password,
    pub code: Option<SecondFactorCode>,
    pub view_only: bool,
    pub accept_key: Option<[u8; 32]>,
}

struct LinkState {
    link: Option<AgentLink>,
    status: UiStatus,
}

/// Connection machinery shared by the commands.
pub struct Controller {
    /// `None` where secrets cannot be stored (not Windows yet).
    store: Option<Arc<dyn SecretStore>>,
    book: Option<BookStore>,
    key: Mutex<Option<Arc<IdentityKey>>>,
    link: Mutex<LinkState>,
    pending: Mutex<HashMap<String, Attempt>>,
    attempt: Mutex<Option<tokio::task::AbortHandle>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Controller {
    pub fn new(store: Option<Arc<dyn SecretStore>>) -> Self {
        Self {
            book: store.clone().map(BookStore::new),
            store,
            key: Mutex::default(),
            link: Mutex::new(LinkState {
                link: None,
                status: UiStatus::only(UiState::Starting),
            }),
            pending: Mutex::default(),
            attempt: Mutex::default(),
        }
    }

    pub fn status(&self) -> UiStatus {
        lock(&self.link).status.clone()
    }

    pub fn attempting(&self) -> bool {
        lock(&self.attempt).is_some()
    }

    pub fn cancel(&self) {
        if let Some(a) = lock(&self.attempt).take() {
            a.abort();
        }
    }

    /// Takes a key change the user is answering; wiped if not taken.
    pub fn take_pending(&self, attempt: &str) -> Result<Attempt, Failure> {
        lock(&self.pending)
            .remove(attempt)
            .ok_or_else(|| Failure::new(Reason::IdentityExpired))
    }

    fn store(&self) -> Result<&Arc<dyn SecretStore>, Failure> {
        self.store
            .as_ref()
            .ok_or_else(|| Failure::new(Reason::StorageUnavailable))
    }

    fn book(&self) -> Result<&BookStore, Failure> {
        self.book
            .as_ref()
            .ok_or_else(|| Failure::new(Reason::StorageUnavailable))
    }

    /// The controller key, read once. A corrupt key is not replaced here
    /// (design decision 8): the user is asked first.
    fn key(&self) -> Result<Arc<IdentityKey>, Failure> {
        let mut key = lock(&self.key);
        if let Some(k) = key.as_ref() {
            return Ok(k.clone());
        }
        let k = match rapport_controller::key::load_or_create(&**self.store()?) {
            Ok(k) => Arc::new(k),
            Err(rapport_controller::key::KeyError::Corrupt(e)) => {
                tracing::warn!("controller key unreadable: {e}");
                return Err(Failure::new(Reason::KeyCorrupt));
            }
            Err(e) => return Err(Failure::with(Reason::StorageUnavailable, e)),
        };
        *key = Some(k.clone());
        Ok(k)
    }

    pub fn regenerate_key(&self) -> Result<(), Failure> {
        let k = rapport_controller::key::regenerate(&**self.store()?)
            .map_err(|e| Failure::with(Reason::StorageUnavailable, e))?;
        tracing::warn!("controller key regenerated at the user's request");
        *lock(&self.key) = Some(Arc::new(k));
        Ok(())
    }

    pub fn known_devices(&self) -> Result<Vec<KnownDevice>, Failure> {
        let book = self
            .book()?
            .load()
            .map_err(|e| Failure::with(Reason::StorageUnavailable, e))?;
        let mut v: Vec<KnownDevice> = book
            .entries()
            .iter()
            .map(|e| KnownDevice {
                device_id: e.device_id.clone(),
                totp: e.totp,
                last_connected_at_s: e.last_connected_at_s,
            })
            .collect();
        v.sort_by_key(|d| std::cmp::Reverse(d.last_connected_at_s));
        Ok(v)
    }

    fn set_link(&self, app: &AppHandle, link: Option<AgentLink>, status: UiStatus) {
        {
            let mut s = lock(&self.link);
            s.link = link;
            if s.status == status {
                return;
            }
            s.status = status.clone();
        }
        let _ = app.emit(STATUS_EVENT, status);
    }

    fn set_status(&self, app: &AppHandle, status: UiStatus) {
        let link = lock(&self.link).link.clone();
        self.set_link(app, link, status);
    }

    /// The link, or why there is none.
    pub fn link(&self) -> Result<AgentLink, Failure> {
        let s = lock(&self.link);
        if let Some(l) = s.link.as_ref().filter(|l| !l.is_closed()) {
            return Ok(l.clone());
        }
        let e = if s.status.state == UiState::Untrusted.code() {
            ConnectError::AgentUntrusted("the local agent failed its check".into())
        } else {
            ConnectError::AgentNotRunning
        };
        Err(Failure::connect(&e))
    }
}

/// What this client says about itself in `ConnectRequest`.
pub fn version_info() -> VersionInfo {
    let platform = if cfg!(windows) {
        Platform::Windows
    } else if cfg!(target_os = "macos") {
        Platform::Macos
    } else {
        Platform::Linux
    };
    VersionInfo {
        protocol_major: rapport_protocol::PROTOCOL_MAJOR,
        protocol_minor: rapport_protocol::PROTOCOL_MINOR,
        client_version: env!("CARGO_PKG_VERSION").into(),
        platform: platform.into(),
        features: Vec::new(),
    }
}

pub fn new_attempt_id() -> Result<String, Failure> {
    let id = rapport_crypto::SessionId::random().map_err(internal)?;
    Ok(crate::commands::to_hex(id.as_bytes()))
}

/// Keeps a link to the local agent for the client's lifetime: connects,
/// follows its status, and retries with backoff when it goes away
/// (design §5).
pub fn start(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let mut failures = 0u32;
        loop {
            let ctl = &app.state::<Client>().inner().controller;
            match open_link().await {
                Ok(link) => match link.watch_status().await {
                    Ok(s) => {
                        failures = 0;
                        tracing::info!("connected to the local agent");
                        ctl.set_link(&app, Some(link.clone()), UiStatus::from_agent(&s));
                        // Read once; later changes arrive as events.
                        if let Err(e) = link.auth_settings().await {
                            tracing::warn!("unattended settings unavailable: {e}");
                        }
                        follow(&app, &link).await;
                        tracing::info!("local agent connection lost");
                        ctl.set_link(&app, None, UiStatus::only(UiState::NotRunning));
                        let _ = app.emit(crate::unattended::AUTH_EVENT, None::<()>);
                    }
                    Err(e) => {
                        tracing::warn!("local agent status unavailable: {e}");
                        ctl.set_link(&app, None, UiStatus::only(UiState::NotRunning));
                    }
                },
                Err(IpcError::PeerRejected(who)) => {
                    // Logged with the program found (design §5).
                    tracing::warn!("security: the local agent pipe is served by {who}");
                    ctl.set_link(&app, None, UiStatus::only(UiState::Untrusted));
                }
                Err(IpcError::Unsupported) => {
                    ctl.set_link(&app, None, UiStatus::only(UiState::Unsupported));
                    return;
                }
                Err(e) => {
                    if failures == 0 {
                        tracing::info!("local agent not reachable: {e}");
                    }
                    ctl.set_link(&app, None, UiStatus::only(UiState::NotRunning));
                }
            }
            tokio::time::sleep(rapport_controller::link::retry_delay(failures)).await;
            failures = failures.saturating_add(1);
        }
    });
}

/// Passes status and settings changes to the UI until the link closes.
async fn follow(app: &AppHandle, link: &AgentLink) {
    let mut status = link.status();
    let mut auth = link.auth_settings_events();
    auth.mark_changed();
    loop {
        tokio::select! {
            () = link.closed() => return,
            changed = auth.changed() => {
                if changed.is_err() {
                    return;
                }
                let s = auth
                    .borrow_and_update()
                    .as_ref()
                    .map(crate::unattended::UiAuthSettings::from);
                if let Some(s) = s {
                    let _ = app.emit(crate::unattended::AUTH_EVENT, s);
                }
            }
            changed = status.changed() => {
                if changed.is_err() {
                    return;
                }
                let s = status.borrow_and_update().clone();
                if let Some(s) = s {
                    app.state::<Client>().controller.set_status(app, UiStatus::from_agent(&s));
                }
            }
        }
    }
}

async fn open_link() -> Result<AgentLink, IpcError> {
    let sid = rapport_ipc::pipe::current_user_sid()?;
    let name = rapport_ipc::name::pipe_name(&sid, None);
    let check =
        rapport_ipc::ExpectedPeer::sibling(&rapport_ipc::peer::agent_exe_name(), vec![sid])?;
    AgentLink::connect(&name, &check, version_info()).await
}

fn stage_code(s: Stage) -> &'static str {
    match s {
        Stage::Contacting => "contacting",
        Stage::Authenticating => "authenticating",
        Stage::Connecting => "connecting",
    }
}

/// Runs one attempt (cancellable with `cancel_connect`) and starts the
/// session. Returns the session ID.
pub async fn connect(app: AppHandle, attempt: Attempt) -> Result<String, Failure> {
    let ctl = &app.state::<Client>().inner().controller;
    let link = ctl.link()?;
    let key = ctl.key()?;
    let book = ctl.book()?.clone();
    let opts = ConnectOptions::new(version_info());
    let events = app.clone();
    let id = attempt.id.clone();
    let task = tokio::spawn(async move {
        let mut progress = |stage: Stage| {
            let _ = events.emit(
                PROGRESS_EVENT,
                Progress {
                    attempt: id.clone(),
                    stage: stage_code(stage),
                },
            );
        };
        let params = ConnectParams {
            target: attempt.target.clone(),
            password: &attempt.password,
            second_factor: attempt.code.as_ref(),
            accept_key: attempt.accept_key,
        };
        let r = rapport_controller::connect(&link, &key, &book, params, &opts, &mut progress).await;
        (r, attempt)
    });
    *lock(&ctl.attempt) = Some(task.abort_handle());
    let joined = task.await;
    lock(&ctl.attempt).take();
    let (result, attempt) = match joined {
        Ok(r) => r,
        Err(e) if e.is_cancelled() => return Err(Failure::new(Reason::Cancelled)),
        Err(e) => return Err(internal(e)),
    };
    match result {
        Ok(conn) => start_session(app.clone(), conn, attempt.view_only).await,
        Err(ConnectError::IdentityChanged { old, new }) => {
            let prompt = IdentityPrompt {
                attempt: attempt.id.clone(),
                device_id: attempt.target.as_str().to_owned(),
                old_fingerprint: key_fingerprint(&old),
                new_fingerprint: key_fingerprint(&new),
            };
            keep_for_confirmation(&app, attempt, new);
            let mut f = Failure::connect(&ConnectError::IdentityChanged { old, new });
            f.identity = Some(Box::new(prompt));
            Err(f)
        }
        Err(e) => Err(Failure::connect(&e)),
    }
}

/// Keeps the attempt (and its password) for [`CONFIRM_WINDOW`]; the user
/// either accepts `new` or the password is wiped.
fn keep_for_confirmation(app: &AppHandle, mut attempt: Attempt, new: [u8; 32]) {
    attempt.accept_key = Some(new);
    let id = attempt.id.clone();
    lock(&app.state::<Client>().controller.pending).insert(id.clone(), attempt);
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(CONFIRM_WINDOW).await;
        if lock(&app.state::<Client>().controller.pending)
            .remove(&id)
            .is_some()
        {
            tracing::info!("identity change not confirmed in time; password wiped");
        }
    });
}

#[cfg(windows)]
async fn start_session(
    app: AppHandle,
    conn: rapport_controller::Connection,
    view_only: bool,
) -> Result<String, Failure> {
    let id = *conn.session.id();
    crate::session::run(
        app,
        id,
        conn.peer,
        conn.events,
        conn.early,
        None,
        Some(conn.session),
        Some(conn.recovery),
        view_only,
    )
    .await?;
    Ok(crate::commands::session_hex(&id))
}

#[cfg(not(windows))]
async fn start_session(
    _app: AppHandle,
    conn: rapport_controller::Connection,
    _view_only: bool,
) -> Result<String, Failure> {
    conn.session.hang_up(ErrorCode::Internal).await;
    Err(Failure::new(Reason::UnsupportedPlatform))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_status_maps_to_the_home_page() {
        let s = UiStatus::from_agent(&AgentStatus {
            signal: SignalState::Online as i32,
            device_id: "12345678903".into(),
            ..Default::default()
        });
        assert_eq!(s.state, "online");
        assert_eq!(s.device_id.as_deref(), Some("12345678903"));
        assert_eq!(s.offline_reason, None);

        let s = UiStatus::from_agent(&AgentStatus {
            signal: SignalState::Offline as i32,
            offline_reason: ErrorCode::InviteRequired as i32,
            ..Default::default()
        });
        assert_eq!(s.state, "offline");
        assert_eq!(s.device_id, None);
        assert_eq!(s.offline_reason, Some("invite-required"));

        // A malformed ID from the agent is not shown.
        let s = UiStatus::from_agent(&AgentStatus {
            signal: SignalState::Connecting as i32,
            device_id: "12345678904".into(),
            offline_reason: ErrorCode::DeviceRevoked as i32,
            ..Default::default()
        });
        assert_eq!(
            (s.state, s.device_id, s.offline_reason),
            ("connecting", None, None)
        );
    }

    #[test]
    fn state_codes_are_listed() {
        let all = [
            UiState::Starting,
            UiState::NotRunning,
            UiState::Untrusted,
            UiState::Unsupported,
            UiState::Connecting,
            UiState::Online,
            UiState::Offline,
        ];
        let codes: Vec<&str> = all.iter().map(|s| s.code()).collect();
        assert_eq!(codes, UiState::ALL_CODES);
    }

    #[test]
    fn pending_attempts_are_taken_once() {
        let ctl = Controller::new(None);
        lock(&ctl.pending).insert(
            "a".into(),
            Attempt {
                id: "a".into(),
                target: DeviceId::parse("12345678903").unwrap(),
                password: Password::new("pw".into()),
                code: None,
                view_only: false,
                accept_key: Some([1; 32]),
            },
        );
        assert_eq!(ctl.take_pending("a").unwrap().accept_key, Some([1; 32]));
        assert_eq!(
            ctl.take_pending("a").err().unwrap().reason,
            "identity-expired"
        );
    }

    #[test]
    fn without_storage_nothing_connects() {
        let ctl = Controller::new(None);
        assert_eq!(ctl.key().err().unwrap().reason, "storage-unavailable");
        assert_eq!(ctl.link().err().unwrap().reason, "agent-not-running");
    }
}
