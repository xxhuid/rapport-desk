//! The agent's side of the local IPC (`docs/stage2-ipc-design.md` §6):
//! the controller on this computer borrows the agent's signaling
//! connection and reads its status through it.
//!
//! * [`listen`] accepts pipe connections and keeps only the expected
//!   program (design §2.3);
//! * [`conn`] runs one task per connection: handshake, checks, writing;
//! * [`Hub`] lives on the agent's main loop and does what needs the
//!   session table and the signaling connection.

pub mod conn;

use std::collections::HashMap;
use std::sync::Arc;

use rapport_ipc::message::{error_reply, tier_for};
use rapport_ipc::pipe::PipeListener;
use rapport_ipc::{IpcError, PeerCheck};
use rapport_protocol::v1::{
    AgentStatus, ErrorCode, IncomingSessionInfo, IpcMessage, IpcOk, IpcTier, LocalSessionOpened,
    SignalState, VersionInfo, ipc_message::Body,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch};

use crate::router::LocalId;
use crate::sessions::manager::Manager;
use crate::settings::Settings;
use crate::signal::{OfflineReason, Status};

/// A byte stream to one client: a pipe instance, or memory in tests.
pub trait Duplex: AsyncRead + AsyncWrite + Send + Unpin + 'static {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> Duplex for T {}

/// A client that passed the program check, before its handshake.
pub struct Accepted {
    pub stream: Box<dyn Duplex>,
    pub tier: IpcTier,
    /// Its token is elevated (UAC); see `settings`.
    pub elevated: bool,
    /// For the log: process ID and program path.
    pub peer: String,
}

/// From connection tasks to the main loop.
#[derive(Debug)]
pub enum ToHub {
    Open {
        id: LocalId,
        out: mpsc::Sender<IpcMessage>,
    },
    Request {
        id: LocalId,
        request_id: u64,
        /// Boxed: an envelope is much larger than the other variants.
        body: Box<Body>,
    },
    Closed(LocalId),
}

/// `peer_out` from all local clients together: well below the signaling
/// server's limit for the device's one connection (20/s, burst 50), which
/// closes the connection when exceeded, so heartbeats and the sessions of
/// controllers connecting to this device keep room (IPC security review
/// M1).
pub const PEER_OUT_BURST: f64 = 20.0;
pub const PEER_OUT_PER_S: f64 = 8.0;

/// A token bucket.
pub struct Bucket {
    tokens: f64,
    burst: f64,
    per_s: f64,
    at: std::time::Instant,
}

impl Bucket {
    pub fn new(burst: f64, per_s: f64, now: std::time::Instant) -> Self {
        Self {
            tokens: burst,
            burst,
            per_s,
            at: now,
        }
    }

    pub fn take(&mut self, now: std::time::Instant) -> bool {
        let dt = now.saturating_duration_since(self.at).as_secs_f64();
        self.at = now;
        self.tokens = (self.tokens + dt * self.per_s).min(self.burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Messages from the hub waiting to be written to one client. A client
/// that lets this fill up is disconnected (design §6.1).
const OUT_QUEUE: usize = 256;
const TO_HUB_QUEUE: usize = 256;

/// Starts accepting connections on pipe `name`. Each one must pass
/// `check`; its tier follows from its Windows session (design §5).
pub fn listen(
    name: &str,
    agent_session: u32,
    check: Arc<dyn PeerCheck>,
) -> Result<mpsc::Receiver<Accepted>, IpcError> {
    let mut listener = PipeListener::bind(name)?;
    tracing::info!("local IPC on {}", listener.name());
    let (tx, rx) = mpsc::channel(4);
    tokio::spawn(async move {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!("local IPC stopped: {e}");
                    break;
                }
            };
            let peer = match peer.and_then(|p| match check.check(&p) {
                Ok(()) => Ok(p),
                Err(why) => Err(IpcError::PeerRejected(why)),
            }) {
                Ok(p) => p,
                Err(e) => {
                    // Dropping the stream closes this pipe instance.
                    tracing::warn!("local IPC connection refused: {e}");
                    continue;
                }
            };
            let accepted = Accepted {
                stream: Box::new(stream),
                tier: tier_for(peer.session_id, agent_session),
                elevated: peer.elevated,
                peer: format!(
                    "process {} ({}){}",
                    peer.pid,
                    peer.exe.display(),
                    if peer.elevated { ", elevated" } else { "" }
                ),
            };
            if tx.send(accepted).await.is_err() {
                break;
            }
        }
    });
    Ok(rx)
}

/// What the main loop got from the hub.
pub enum HubEvent {
    Accepted(Accepted),
    Message(ToHub),
}

/// The IPC's state on the main loop.
pub struct Hub {
    accepted: Option<mpsc::Receiver<Accepted>>,
    to_hub: mpsc::Sender<ToHub>,
    from_conns: mpsc::Receiver<ToHub>,
    conns: HashMap<LocalId, mpsc::Sender<IpcMessage>>,
    status: watch::Sender<AgentStatus>,
    next_id: u64,
    version: VersionInfo,
    /// `peer_out` of all clients together.
    peer_out: Bucket,
    settings: Option<Arc<Settings>>,
}

impl Hub {
    /// `accepted`: verified clients, or `None` without IPC. `settings`:
    /// the unattended settings service (design 2.7), if any.
    pub fn new(
        accepted: Option<mpsc::Receiver<Accepted>>,
        version: VersionInfo,
        settings: Option<Arc<Settings>>,
    ) -> Self {
        let (to_hub, from_conns) = mpsc::channel(TO_HUB_QUEUE);
        Self {
            accepted,
            to_hub,
            from_conns,
            conns: HashMap::new(),
            status: watch::channel(AgentStatus::default()).0,
            next_id: 1,
            version,
            peer_out: Bucket::new(PEER_OUT_BURST, PEER_OUT_PER_S, std::time::Instant::now()),
            settings,
        }
    }

    /// The next thing to handle (for the main loop's `select!`).
    pub async fn next(&mut self) -> HubEvent {
        let accepted = async {
            match &mut self.accepted {
                Some(rx) => rx.recv().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            Some(a) = accepted => HubEvent::Accepted(a),
            // Never closes: the hub keeps a sender.
            Some(m) = self.from_conns.recv() => HubEvent::Message(m),
        }
    }

    pub fn handle(&mut self, ev: HubEvent, manager: &mut Manager) {
        match ev {
            HubEvent::Accepted(a) => {
                let id = LocalId(self.next_id);
                self.next_id += 1;
                tracing::info!("local IPC client #{} connected: {}", id.0, a.peer);
                tokio::spawn(conn::serve(
                    a.stream,
                    conn::ConnContext {
                        tier: a.tier,
                        elevated: a.elevated,
                        id,
                        hub: self.to_hub.clone(),
                        status: self.status.subscribe(),
                        version: self.version.clone(),
                        settings: self.settings.clone(),
                    },
                ));
            }
            HubEvent::Message(ToHub::Open { id, out }) => {
                self.conns.insert(id, out);
            }
            HubEvent::Message(ToHub::Closed(id)) => {
                self.forget(id, manager);
                tracing::info!("local IPC client #{} disconnected", id.0);
            }
            HubEvent::Message(ToHub::Request {
                id,
                request_id,
                body,
            }) => {
                // Queued before the client was dropped: not carried out
                // (IPC security review L4).
                if !self.conns.contains_key(&id) {
                    return;
                }
                let reply = if matches!(*body, Body::PeerOut(_))
                    && !self.peer_out.take(std::time::Instant::now())
                {
                    error_reply(request_id, ErrorCode::RateLimited, "device-wide limit")
                } else {
                    request(manager, id, request_id, *body)
                };
                self.send(id, reply, manager);
            }
        }
    }

    /// An event (`peer_in`, `turn_credentials`, a session's `Error`) for
    /// client `id`.
    pub fn event(&mut self, id: LocalId, body: Body, manager: &mut Manager) {
        self.send(
            id,
            IpcMessage {
                request_id: 0,
                body: Some(body),
            },
            manager,
        );
    }

    fn send(&mut self, id: LocalId, msg: IpcMessage, manager: &mut Manager) {
        let Some(tx) = self.conns.get(&id) else {
            return;
        };
        if tx.try_send(msg).is_err() {
            // Full (the client does not read) or gone. Dropping our sender
            // ends its connection task.
            tracing::warn!(
                "local IPC client #{} is not keeping up; disconnecting",
                id.0
            );
            self.forget(id, manager);
        }
    }

    fn forget(&mut self, id: LocalId, manager: &mut Manager) {
        self.conns.remove(&id);
        manager.drop_local_owner(id);
    }

    /// Publishes the agent's status to watching clients when it changed.
    pub fn set_status(&self, status: AgentStatus) {
        self.status.send_if_modified(|cur| {
            let changed = *cur != status;
            *cur = status;
            changed
        });
    }
}

/// Answers a request the connection task already checked (direction,
/// tier, field formats).
fn request(manager: &mut Manager, id: LocalId, request_id: u64, body: Body) -> IpcMessage {
    let ok = |body| IpcMessage {
        request_id,
        body: Some(body),
    };
    let fail = |code: ErrorCode| error_reply(request_id, code, "");
    match body {
        Body::OpenLocalSession(o) => match manager.open_local(id, &o.target_device_id) {
            Ok(sid) => {
                tracing::debug!("local IPC client #{}: session {sid:?} opened", id.0);
                ok(Body::LocalSessionOpened(LocalSessionOpened {
                    session_id: sid.as_bytes().to_vec(),
                }))
            }
            Err(c) => fail(c),
        },
        Body::CloseLocalSession(c) => {
            if manager.close_local(id, &c.session_id) {
                ok(Body::Ok(IpcOk {}))
            } else {
                fail(ErrorCode::SessionUnknown)
            }
        }
        Body::PeerOut(env) => match manager.send_local(id, env) {
            Ok(()) => ok(Body::Ok(IpcOk {})),
            Err(c) => fail(c),
        },
        Body::EndSession(e) => {
            let ended = rapport_crypto::SessionId::from_bytes(&e.session_id)
                .is_ok_and(|sid| manager.end_by_local_user(&sid));
            if ended {
                ok(Body::Ok(IpcOk {}))
            } else {
                fail(ErrorCode::SessionUnknown)
            }
        }
        _ => fail(ErrorCode::UnexpectedMessage),
    }
}

/// The status a client sees (`AgentStatus`).
pub fn agent_status(
    status: &Status,
    device_id: Option<&str>,
    sessions: Vec<IncomingSessionInfo>,
) -> AgentStatus {
    let (signal, reason) = match status {
        Status::Connecting => (SignalState::Connecting, None),
        Status::Online { .. } => (SignalState::Online, None),
        Status::Offline(r) => (
            SignalState::Offline,
            match r {
                OfflineReason::Disconnected => None,
                OfflineReason::Revoked => Some(ErrorCode::DeviceRevoked),
                OfflineReason::UpgradeRequired => Some(ErrorCode::UpgradeRequired),
                OfflineReason::InviteRequired => Some(ErrorCode::InviteRequired),
                OfflineReason::InviteInvalid => Some(ErrorCode::InviteInvalid),
            },
        ),
    };
    let device_id = match status {
        Status::Online { device_id } => device_id.clone(),
        _ => device_id.unwrap_or_default().to_owned(),
    };
    AgentStatus {
        signal: signal.into(),
        device_id,
        offline_reason: reason.map_or(0, Into::into),
        sessions,
    }
}

/// Starts the IPC for the default pipe (or the one for `data_dir`), with
/// the production program check. `Err` when it cannot run here.
pub fn start(data_dir: Option<&std::path::Path>) -> Result<mpsc::Receiver<Accepted>, IpcError> {
    let sid = rapport_ipc::pipe::current_user_sid()?;
    let session = rapport_ipc::pipe::own_session_id()?;
    let name = rapport_ipc::name::pipe_name(&sid, data_dir);
    listen(&name, session, Arc::new(clients(&sid)?))
}

/// Who may connect: `rapport-client` next to this program, run by this
/// user (design §2.3). Builds with `dev-setup` also accept this program
/// itself, for `rapport-agent dev-setup ipc-status`; release builds never
/// have that feature.
fn clients(sid: &str) -> std::io::Result<AnyOf> {
    use rapport_ipc::ExpectedPeer;
    use rapport_ipc::peer::client_exe_name;
    #[allow(unused_mut)]
    let mut allowed = vec![ExpectedPeer::sibling(
        &client_exe_name(),
        vec![sid.to_owned()],
    )?];
    #[cfg(feature = "dev-setup")]
    allowed.push(ExpectedPeer::sibling(
        &rapport_ipc::peer::agent_exe_name(),
        vec![sid.to_owned()],
    )?);
    Ok(AnyOf(allowed))
}

/// Passes if any of the checks passes.
pub struct AnyOf(pub Vec<rapport_ipc::ExpectedPeer>);

impl PeerCheck for AnyOf {
    fn check(&self, peer: &rapport_ipc::PeerInfo) -> Result<(), String> {
        let mut last = String::from("no program is allowed");
        for c in &self.0 {
            match c.check(peer) {
                Ok(()) => return Ok(()),
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

#[cfg(test)]
pub(crate) mod tests;
