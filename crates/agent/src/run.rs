//! The agent's main loop (`docs/stage2-agent-design.md` §2): load the local
//! state, stay online at the signaling server and route what arrives.
//! Incoming sessions are served by [`Manager`].

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use rapport_crypto::IdentityKey;
use rapport_ipc::IpcError;
use rapport_keystore::data_dir;
use rapport_keystore::logging::LogFiles;
use rapport_keystore::{FileStore, SecretStore};
use rapport_protocol::v1::{Platform, VersionInfo, ipc_message};
use rapport_protocol::{PROTOCOL_MAJOR, PROTOCOL_MINOR};
use tokio::sync::{mpsc, watch};

use crate::audit::AuditLog;
use crate::config::AgentConfig;
use crate::controllers::{ControllerList, InvalidReason, RecentControllers};
use crate::ipc::{Accepted, Hub};
use crate::paths::AgentPaths;
use crate::sessions::hooks::{AuditSink, lockout_event, note};
use crate::sessions::host::Host;
use crate::sessions::incoming::SessionOptions;
use crate::sessions::limits::{AuthLimits, NoticeGate};
use crate::sessions::manager::{Deps, Manager};
use crate::shell::{Notice, ShellCommand, View, ViewStatus};
use crate::signal::{
    self, ClientConfig, DeviceIdStore, OfflineReason, SignalEvent, Status, Timing,
};
use crate::state::AgentState;

type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const EVENT_QUEUE: usize = 256;

#[derive(Debug, Default, PartialEq)]
struct Options {
    data_dir: Option<PathBuf>,
    /// Started by the Run entry at sign-in (design §8.3).
    autostart: bool,
    /// For the first registration (ADR 0004); else `invite_code` in
    /// `agent.toml`.
    invite: Option<rapport_protocol::invite::InviteCode>,
}

fn options(args: &[String]) -> Res<Options> {
    let mut o = Options::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--data-dir" => {
                o.data_dir = Some(it.next().ok_or("--data-dir needs a value")?.into());
            }
            "--autostart" => o.autostart = true,
            "--invite" => {
                let raw = it.next().ok_or("--invite needs a value")?;
                o.invite = Some(
                    rapport_protocol::invite::InviteCode::parse(raw)
                        .ok_or("--invite: not a valid invite code (XXXX-XXXX-XXXX-XXXX)")?,
                );
            }
            other => return Err(format!("unknown argument {other}").into()),
        }
    }
    Ok(o)
}

pub fn run(args: &[String], logs: &LogFiles) -> Res<()> {
    let opt = options(args)?;
    // The pipe name follows `--data-dir` as given, like the single-instance
    // lock (IPC design §2.1).
    let ipc_dir = opt.data_dir.clone();
    // Before the data directory is touched: two agents must not migrate
    // or use the same files at once (design §8.3).
    let Some(_instance) = single_instance(opt.data_dir.as_deref()) else {
        tracing::info!("another agent is already running; exiting");
        show_message(&localizer().format("agent-already-running", None), false);
        return Ok(());
    };
    // The Run entry starts the program without `--data-dir`: only the
    // default installation manages it.
    let manages_autostart = opt.data_dir.is_none() && !cfg!(debug_assertions);
    let (paths, moved_from) = prepare_data_dir(opt.data_dir)?;
    if let Err(e) = logs.set_dir(&paths.logs_dir()) {
        tracing::warn!(
            "cannot write log files to {}: {e}",
            paths.logs_dir().display()
        );
    }
    // The version line in `main` came before the log files were known.
    tracing::info!(
        "{} {}, data directory {}{}",
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        paths.dir().display(),
        if opt.autostart {
            " (started at sign-in)"
        } else {
            ""
        }
    );
    log_move(&paths, moved_from.as_ref());
    let cfg = AgentConfig::load_or_create(&paths.config_file())?;
    if manages_autostart {
        // Every start: a moved program gets its path corrected.
        if let Err(e) = crate::autostart::apply(cfg.autostart) {
            tracing::warn!("cannot update the autostart entry: {e}");
        }
    }
    let store: Arc<dyn SecretStore> = Arc::new(FileStore::for_current_user(paths.secrets_dir())?);
    crate::auth_store::use_lock_file(paths.totp_lock_file());
    let key = Arc::new(crate::identity::load_or_create(&*store)?);
    let state = AgentState::load(&paths.state_file(), &key.public_key().to_bytes())?;
    match state.device_id() {
        Some(id) => tracing::info!("device ID {id}"),
        None => tracing::info!("no device ID yet; registering on first connection"),
    }
    let invite = Arc::new(crate::invite::InviteFile::new(
        opt.invite,
        paths.config_file(),
    ));
    let client = ClientConfig {
        endpoints: cfg.endpoints()?,
        version: version_info(),
        locale: rapport_i18n::system_locale().to_owned(),
        timing: Timing::default(),
        invite: invite.clone(),
    };
    let audit: Arc<dyn AuditSink> = Arc::new(AuditLog::open(
        &paths.audit_dir(),
        &paths.audit_head_file(),
        cfg.audit.retention(),
        env!("CARGO_PKG_VERSION"),
    ));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let controllers = Arc::new(ControllerList::open(
        &paths.controllers_file(),
        key.clone(),
        store.clone(),
        cfg.trust.expire_days(),
    ));
    let deps = Deps {
        key: key.clone(),
        store: store.clone(),
        version: version_info(),
        host: platform_host(),
        controllers: controllers.clone(),
        recent: Arc::new(RecentControllers::open(&paths.recent_controllers_file())),
        limiter: Arc::new(AuthLimits::open(&paths.auth_limits_file())),
        audit: audit.clone(),
        options: SessionOptions::default(),
    };
    let state = Arc::new(state);
    let settings = Arc::new(
        crate::settings::Settings::new(
            store,
            key.public_key(),
            state.clone(),
            Some(invite),
            paths.settings_file(),
        )
        .with_audit(audit)
        .with_controllers(controllers),
    );
    let stop = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(windows)]
    {
        // The window procedure runs on this (main) thread; the agent on a
        // runtime thread. They meet only in `ShellLink` / `UiContext`.
        let (commands_tx, commands) = mpsc::unbounded_channel();
        let (view_tx, view) = watch::channel(View::default());
        let link = ShellLink {
            commands,
            view: view_tx,
        };
        let ctx = crate::ui::UiContext {
            commands: commands_tx,
            view,
            localizer: localizer(),
            logs_dir: paths.logs_dir(),
            config_file: paths.config_file(),
            autostart: cfg.autostart,
            manages_autostart,
        };
        let agent = std::thread::Builder::new()
            .name("agent".into())
            .spawn(move || {
                rt.block_on(async {
                    let ipc = crate::ipc::start(ipc_dir.as_deref());
                    serve(
                        client,
                        key,
                        state,
                        deps,
                        Some(link),
                        (ipc, Some(settings)),
                        stop,
                    )
                    .await;
                });
            })?;
        // Returns when the user quits or the agent stopped. Without a shell
        // (no indicator: security rule 5) the agent stops too, since
        // dropping `ctx` closes the command channel.
        crate::ui::windows::run(ctx);
        if agent.join().is_err() {
            return Err("the agent thread failed".into());
        }
    }
    // Other platforms get their shell with stage 3.
    #[cfg(not(windows))]
    rt.block_on(async {
        let ipc = crate::ipc::start(ipc_dir.as_deref());
        serve(client, key, state, deps, None, (ipc, Some(settings)), stop).await;
    });
    Ok(())
}

fn localizer() -> rapport_i18n::Localizer {
    rapport_i18n::Localizer::new(rapport_i18n::system_locale())
}

/// The single-instance lock; `None` if another agent holds it.
#[cfg(windows)]
fn single_instance(data_dir: Option<&std::path::Path>) -> Option<crate::ui::windows::Instance> {
    crate::ui::windows::single_instance(&crate::shell::instance_name(data_dir))
}

/// Other platforms: stage 3 (their service managers keep one instance).
#[cfg(not(windows))]
fn single_instance(_data_dir: Option<&std::path::Path>) -> Option<()> {
    Some(())
}

/// A message for the user: a dialog in windowless release builds; the log
/// (console) has it otherwise.
fn show_message(text: &str, error: bool) {
    #[cfg(windows)]
    if !cfg!(debug_assertions) {
        crate::ui::windows::message_box(&localizer().format("app-name", None), text, error);
    }
    let _ = (text, error);
}

/// The agent could not start (called by `main`).
pub fn show_start_error(error: &str) {
    let mut args = rapport_i18n::Args::new();
    args.set("error", error.to_owned());
    show_message(&localizer().format("agent-start-failed", Some(&args)), true);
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

/// The data directory: `--data-dir` as given, or the default for this
/// build (created, checked, and filled from the old location once).
#[cfg(feature = "dev-setup")]
pub fn open_data_dir(arg: Option<PathBuf>) -> Res<AgentPaths> {
    let (paths, moved_from) = prepare_data_dir(arg)?;
    log_move(&paths, moved_from.as_ref());
    Ok(paths)
}

/// As [`open_data_dir`], but the move is only reported back: the caller
/// logs it once the log files are open (it happens before they are).
fn prepare_data_dir(arg: Option<PathBuf>) -> Res<(AgentPaths, Option<AgentPaths>)> {
    if let Some(d) = arg {
        let paths = AgentPaths::new(d);
        data_dir::prepare(paths.data(), &[])?;
        return Ok((paths, None));
    }
    let d = data_dir::defaults(data_dir::Role::Agent)?;
    data_dir::prepare(&d.data, &d.restrict)?;
    let data = AgentPaths::from(d.data);
    let mut moved_from = None;
    if let Some(legacy) = d.legacy.map(AgentPaths::from) {
        let open = |dir: &std::path::Path| -> Result<Box<dyn SecretStore>, rapport_keystore::KeystoreError> {
            Ok(Box::new(FileStore::for_current_user(dir)?))
        };
        if crate::migrate::migrate(&legacy, &data, &open)? == crate::migrate::Outcome::Moved {
            moved_from = Some(legacy);
        }
    }
    Ok((data, moved_from))
}

fn log_move(paths: &AgentPaths, moved_from: Option<&AgentPaths>) {
    if let Some(legacy) = moved_from {
        tracing::info!(
            "moved the agent data from {} to {}",
            legacy.dir().display(),
            paths.dir().display()
        );
    }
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

/// The shell's side of the agent: its commands and the view it shows.
pub struct ShellLink {
    pub commands: mpsc::UnboundedReceiver<ShellCommand>,
    pub view: watch::Sender<View>,
}

/// Keeps the shell's [`View`] current.
struct ViewKeeper {
    link: Option<ShellLink>,
    view: View,
    notices: u64,
}

impl ViewKeeper {
    fn publish(&mut self) {
        if let Some(l) = &self.link {
            let v = self.view.clone();
            l.view.send_if_modified(|cur| {
                let changed = *cur != v;
                *cur = v;
                changed
            });
        }
    }

    fn notice(&mut self, n: Notice) {
        self.notices += 1;
        self.view.notice = Some((self.notices, n));
    }

    fn on_status(&mut self, status: &Status) {
        let before = self.view.status;
        self.view.status = match status {
            Status::Connecting => ViewStatus::Connecting,
            Status::Online { device_id } => {
                self.view.device_id = Some(device_id.clone());
                ViewStatus::Online
            }
            Status::Offline(r) => ViewStatus::Offline(*r),
        };
        if before != self.view.status {
            match self.view.status {
                ViewStatus::Offline(OfflineReason::Revoked) => self.notice(Notice::Revoked),
                ViewStatus::Offline(OfflineReason::UpgradeRequired) => {
                    self.notice(Notice::UpgradeRequired)
                }
                ViewStatus::Offline(
                    r @ (OfflineReason::InviteRequired | OfflineReason::InviteInvalid),
                ) => self.notice(Notice::Invite(r)),
                _ => {}
            }
        }
    }
}

/// Verified local clients (or why there are none), and the settings
/// service they may use.
pub type LocalSide = (
    Result<mpsc::Receiver<Accepted>, IpcError>,
    Option<Arc<crate::settings::Settings>>,
);

/// Runs until `shutdown` completes, the shell asks to quit, or the
/// signaling client stops for good.
pub async fn serve(
    cfg: ClientConfig,
    key: Arc<IdentityKey>,
    ids: Arc<dyn DeviceIdStore>,
    deps: Deps,
    shell: Option<ShellLink>,
    (ipc, settings): LocalSide,
    shutdown: impl Future<Output = ()>,
) {
    let known_id = ids.device_id();
    let (ev_tx, mut ev_rx) = mpsc::channel(EVENT_QUEUE);
    let (signal, _task) = signal::spawn(cfg, key, ids, ev_tx);
    let mut status = signal.status();
    let version = deps.version.clone();
    let mut lockouts = deps.limiter.events();
    let audit = deps.audit.clone();
    let mut audit_problems = audit.problems();
    let mut audit_notice_at: Option<std::time::Instant> = None;
    let mut notice_gate = NoticeGate::default();
    let mut manager = Manager::new(deps, signal);
    let mut keeper = ViewKeeper {
        view: View {
            device_id: known_id,
            ..Default::default()
        },
        link: shell,
        notices: 0,
    };
    if keeper.link.is_some() {
        manager.enable_prompts();
    }
    let controllers = manager.controllers();
    if let Some(reason) = controllers.invalid() {
        note(
            &*audit,
            rapport_protocol::audit::Event::ControllerListInvalid {
                reason: invalid_reason(reason),
            },
        );
        keeper.notice(Notice::ControllerListInvalid);
    }
    // At start, then daily (design §3.5).
    let mut expiry = tokio::time::interval(std::time::Duration::from_secs(24 * 3600));
    let ipc = match ipc {
        Ok(rx) => Some(rx),
        Err(IpcError::NameTaken) => {
            // Being controlled does not need the IPC; carry on without it.
            tracing::warn!("local IPC: another program holds the pipe name");
            keeper.notice(Notice::PipeTaken);
            None
        }
        Err(e) => {
            tracing::warn!("local IPC unavailable: {e}");
            None
        }
    };
    let mut notice_settings = settings.clone();
    let mut hub = Hub::new(ipc, version, settings);
    keeper.publish();
    tokio::pin!(shutdown);
    let why = loop {
        tokio::select! {
            () = &mut shutdown => break "interrupted",
            cmd = next_command(&mut keeper.link) => match cmd {
                Some(ShellCommand::EndSession(id)) => {
                    manager.end_by_local_user(&id);
                }
                Some(ShellCommand::TrustAnswer { session, allow }) => {
                    manager.answer_trust(&session, allow);
                }
                Some(ShellCommand::Quit) => break "quit from the tray menu",
                Some(ShellCommand::SessionEnding) => {
                    break "Windows is signing out or shutting down";
                }
                // Closed by another program, or never created.
                None => break "the tray window is gone",
            },
            changed = status.changed() => {
                if changed.is_err() {
                    break "the signaling client stopped";
                }
                let s = status.borrow_and_update().clone();
                keeper.on_status(&s);
                // Once online, say once if nobody can connect yet.
                if matches!(s, Status::Online { .. })
                    && let Some(settings) = notice_settings.take()
                    && settings.no_password_notice_due().await
                {
                    keeper.notice(Notice::NoPassword);
                }
            }
            ev = ev_rx.recv() => match ev {
                Some(ev) => {
                    if let Some(n) = on_event(&mut manager, &mut hub, &*audit, ev) {
                        keeper.notice(n);
                    }
                }
                None => break "the signaling client stopped",
            },
            Some(msg) = manager.next() => manager.on_session(msg),
            Some(l) = next_lockout(&mut lockouts) => {
                note(&*audit, lockout_event(&l));
                if notice_gate.allow(&l.kind, std::time::Instant::now()) {
                    keeper.notice(Notice::from(&l));
                }
            }
            Some(()) = next_problem(&mut audit_problems) => {
                // A session may have been refused for it (audit design
                // §3.2); said at most every 10 minutes.
                let now = std::time::Instant::now();
                if audit_notice_at.is_none_or(|t| {
                    now.saturating_duration_since(t) >= crate::sessions::limits::NOTICE_INTERVAL
                }) {
                    audit_notice_at = Some(now);
                    keeper.notice(Notice::AuditUnavailable);
                }
            }
            ev = hub.next() => hub.handle(ev, &mut manager),
            _ = expiry.tick() => {
                if let Some(n) = expire(&controllers, &*audit) {
                    keeper.notice(n);
                }
            }
        }
        for n in manager.take_notices() {
            match n {
                crate::sessions::trust::TrustNotice::SelfJoined { device_id } => {
                    keeper.notice(Notice::TrustedDeviceSelfJoined { device_id });
                }
            }
        }
        keeper.view.trust_prompt = manager.trust_prompt().cloned();
        keeper.view.sessions = manager.active();
        keeper.view.recovering = manager.recovering();
        keeper.publish();
        hub.set_status(crate::ipc::agent_status(
            &status.borrow(),
            keeper.view.device_id.as_deref(),
            manager.active_info(),
        ));
    };
    // `deploy/tools/agent-log-stats.ps1` looks for "shutting down".
    tracing::info!("shutting down: {why}");
    manager.shutdown().await;
    audit.stop();
    keeper.view.sessions.clear();
    keeper.publish();
}

/// The limiter's next lockout; never resolves without one.
async fn next_lockout(
    rx: &mut Option<mpsc::Receiver<crate::sessions::limits::Lockout>>,
) -> Option<crate::sessions::limits::Lockout> {
    match rx {
        Some(r) => match r.recv().await {
            Some(l) => Some(l),
            None => {
                *rx = None;
                std::future::pending().await
            }
        },
        None => std::future::pending().await,
    }
}

/// The audit log's next failed write; never resolves without one.
async fn next_problem(rx: &mut Option<mpsc::Receiver<()>>) -> Option<()> {
    match rx {
        Some(r) => match r.recv().await {
            Some(()) => Some(()),
            None => {
                *rx = None;
                std::future::pending().await
            }
        },
        None => std::future::pending().await,
    }
}

/// Removes trusted devices unused too long; a notice if any were.
fn expire(list: &ControllerList, audit: &dyn AuditSink) -> Option<Notice> {
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let gone = match list.expire(now_s) {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!("cannot remove expired trusted devices: {e}");
            return None;
        }
    };
    for e in &gone {
        note(
            audit,
            rapport_protocol::audit::Event::TrustedDeviceRemoved {
                controller: e.peer(),
                how: rapport_protocol::audit::TrustRemoved::Expired,
            },
        );
    }
    (!gone.is_empty()).then(|| Notice::TrustedDevicesExpired {
        count: u32::try_from(gone.len()).unwrap_or(u32::MAX),
    })
}

fn invalid_reason(r: InvalidReason) -> rapport_protocol::audit::ListInvalid {
    use rapport_protocol::audit::ListInvalid as L;
    match r {
        InvalidReason::Unreadable => L::Unreadable,
        InvalidReason::TooLarge => L::TooLarge,
        InvalidReason::Malformed => L::Malformed,
        InvalidReason::BadSignature => L::BadSignature,
        InvalidReason::OtherDevice => L::OtherDevice,
        InvalidReason::RolledBack => L::RolledBack,
        InvalidReason::Missing => L::Missing,
    }
}

/// The shell's next command; never resolves without a shell.
async fn next_command(link: &mut Option<ShellLink>) -> Option<ShellCommand> {
    match link {
        Some(l) => l.commands.recv().await,
        None => std::future::pending().await,
    }
}

/// Handles a signaling event; returns a notice for the shell, if any.
/// Messages for sessions the local controller started go to it.
fn on_event(
    manager: &mut Manager,
    hub: &mut Hub,
    audit: &dyn AuditSink,
    ev: SignalEvent,
) -> Option<Notice> {
    match ev {
        SignalEvent::Envelope(env) => {
            if let Some((owner, env)) = manager.on_envelope(env) {
                hub.event(owner, ipc_message::Body::PeerIn(env), manager);
            }
        }
        SignalEvent::TurnCredentials(t) => {
            if let Some((owner, t)) = manager.on_turn(t) {
                hub.event(owner, ipc_message::Body::TurnCredentials(t), manager);
            }
        }
        SignalEvent::SessionError(e) => {
            if let Some(owner) = manager.local_owner(&e.session_id) {
                hub.event(owner, ipc_message::Body::Error(e), manager);
            } else {
                // The server could not deliver (the controller went
                // offline); the session's own timeouts end it.
                tracing::debug!("session error {}", e.code().as_str_name());
            }
        }
        SignalEvent::Presence(p) => tracing::debug!("presence of {}: {}", p.device_id, p.online),
        SignalEvent::ClockSkew { seconds } => {
            tracing::warn!("system clock is off by {seconds} s; TOTP checks will fail");
            return Some(Notice::ClockSkew { seconds });
        }
        SignalEvent::DeviceIdAssigned {
            previous,
            device_id,
        } => {
            note(
                audit,
                rapport_protocol::audit::Event::DeviceIdChanged {
                    previous: previous.clone(),
                    device_id: device_id.clone(),
                },
            );
            match previous {
                Some(old) => {
                    tracing::warn!("device ID changed from {old} to {device_id}");
                    return Some(Notice::DeviceIdChanged { device_id });
                }
                None => tracing::info!("registered as device {device_id}"),
            }
        }
    }
    None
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
        let o = options(&["--invite".into(), "abcd-efgh-2345-6789".into()]).unwrap();
        assert_eq!(o.invite.unwrap().as_str(), "ABCDEFGH23456789");
        assert!(options(&["--invite".into(), "abc".into()]).is_err());
        assert!(options(&["--invite".into()]).is_err());
    }

    #[test]
    fn version_matches_the_crate() {
        let v = version_info();
        assert_eq!(v.protocol_major, PROTOCOL_MAJOR);
        assert_eq!(v.client_version, env!("CARGO_PKG_VERSION"));
        assert_ne!(v.platform, 0);
    }
}
