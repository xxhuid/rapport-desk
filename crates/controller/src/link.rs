//! The connection to the agent on this computer
//! (`docs/stage2-client-design.md` §5, `docs/stage2-ipc-design.md`).
//!
//! The controller has no signaling connection of its own: it borrows the
//! agent's through the local IPC. There is **one** IPC connection, shared
//! by every session (milestones 2.6, multi-session rule 3). Messages for a
//! session (`peer_in`, `turn_credentials`, an `Error` naming it) go to that
//! session's inbox; a session that lets its inbox fill up is ended, so it
//! cannot hold up the others.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rapport_crypto::SessionId;
use rapport_ipc::{IpcClient, IpcError, PeerCheck};
use rapport_protocol::device_id::DeviceId;
use rapport_protocol::v1::{
    AgentStatus, AuthSettings, CloseLocalSession, Error as ProtoError, ErrorCode, GetStatus,
    Hangup, OpenLocalSession, PeerEnvelope, Sealed, TurnCredentials, VersionInfo, WatchStatus,
    ipc_message::Body, peer_envelope,
};
use tokio::sync::{mpsc, watch};

/// Messages waiting in one session's inbox (design §5).
pub const INBOX: usize = 64;

/// Something from the signaling server for one session.
pub enum Inbound {
    Envelope(PeerEnvelope),
    Turn(TurnCredentials),
    /// The server could not deliver or refused (`PEER_OFFLINE`, ...).
    Error(ProtoError),
}

impl std::fmt::Debug for Inbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Envelope(e) => f.debug_tuple("Envelope").field(e).finish(),
            // The TURN password is a credential (security rule 6).
            Self::Turn(_) => f.write_str("Turn([REDACTED])"),
            Self::Error(e) => f.debug_tuple("Error").field(e).finish(),
        }
    }
}

type Routes = HashMap<SessionId, mpsc::Sender<Inbound>>;

struct Inner {
    client: IpcClient,
    routes: Mutex<Routes>,
    status: watch::Sender<Option<AgentStatus>>,
    /// This computer's unattended settings (task 2.7), pushed while
    /// status is watched.
    auth: watch::Sender<Option<AuthSettings>>,
    closed: watch::Sender<bool>,
}

impl Inner {
    fn routes(&self) -> MutexGuard<'_, Routes> {
        self.routes.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The IPC connection to the local agent. Cheap to clone.
#[derive(Clone)]
pub struct AgentLink {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for AgentLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentLink")
            .field("closed", &*self.inner.closed.borrow())
            .finish_non_exhaustive()
    }
}

/// How long to wait before connecting again after `attempt` failures in a
/// row: 2 s, then doubling up to 10 s (design §5).
pub fn retry_delay(attempt: u32) -> Duration {
    Duration::from_secs(2u64.saturating_mul(1 << attempt.min(3)).min(10))
}

impl AgentLink {
    /// Connects to the agent's pipe `name` and checks the program serving
    /// it (`check`: `rapport-agent` from the same folder). Platforms
    /// without the IPC yet return [`IpcError::Unsupported`].
    pub async fn connect(
        name: &str,
        check: &dyn PeerCheck,
        version: VersionInfo,
    ) -> Result<Self, IpcError> {
        let (client, events) = rapport_ipc::client::connect(name, check, version).await?;
        Ok(Self::start(client, events))
    }

    /// Starts dispatching for a connected client (tests use an in-memory
    /// stream). Must run inside a tokio runtime.
    pub fn start(client: IpcClient, events: mpsc::Receiver<Body>) -> Self {
        let inner = Arc::new(Inner {
            client,
            routes: Mutex::default(),
            status: watch::Sender::new(None),
            auth: watch::Sender::new(None),
            closed: watch::Sender::new(false),
        });
        tokio::spawn(dispatch(Arc::downgrade(&inner), events));
        Self { inner }
    }

    /// Asks for status events and reads the current status; later changes
    /// arrive on [`AgentLink::status`].
    pub async fn watch_status(&self) -> Result<AgentStatus, IpcError> {
        self.inner
            .client
            .request(Body::WatchStatus(WatchStatus { on: true }))
            .await?;
        match self
            .inner
            .client
            .request(Body::GetStatus(GetStatus {}))
            .await?
        {
            Body::Status(s) => {
                self.inner.status.send_replace(Some(s.clone()));
                Ok(s)
            }
            _ => Err(IpcError::Malformed("expected AgentStatus")),
        }
    }

    /// The agent's latest status (`None` before [`AgentLink::watch_status`]).
    pub fn status(&self) -> watch::Receiver<Option<AgentStatus>> {
        self.inner.status.subscribe()
    }

    /// The latest unattended settings (`None` until read or pushed).
    pub fn auth_settings_events(&self) -> watch::Receiver<Option<AuthSettings>> {
        self.inner.auth.subscribe()
    }

    pub(crate) fn set_auth_settings(&self, s: AuthSettings) {
        self.inner.auth.send_replace(Some(s));
    }

    pub(crate) fn client(&self) -> &IpcClient {
        &self.inner.client
    }

    pub fn is_closed(&self) -> bool {
        *self.inner.closed.borrow()
    }

    /// Resolves once the connection to the agent is gone.
    pub async fn closed(&self) {
        let mut rx = self.inner.closed.subscribe();
        let _ = rx.wait_for(|c| *c).await;
    }

    /// Opens a session to `target`; the agent picks its ID. Cancelling
    /// the call still closes a session the agent opened.
    pub async fn open(&self, target: &DeviceId) -> Result<LocalSession, IpcError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let inner = self.inner.clone();
        let req = Body::OpenLocalSession(OpenLocalSession {
            target_device_id: target.as_str().to_owned(),
        });
        tokio::spawn(async move {
            let reply = inner.client.request(req).await;
            if let Err(Ok(Body::LocalSessionOpened(o))) = tx.send(reply) {
                // Nobody waits for it any more: give the slot back.
                let close = Body::CloseLocalSession(CloseLocalSession {
                    session_id: o.session_id,
                });
                let _ = inner.client.request(close).await;
            }
        });
        let reply = rx.await.map_err(|_| IpcError::Closed)??;
        let Body::LocalSessionOpened(o) = reply else {
            return Err(IpcError::Malformed("expected LocalSessionOpened"));
        };
        let id = SessionId::from_bytes(&o.session_id)
            .map_err(|_| IpcError::Malformed("session ID is not 16 bytes"))?;
        let (tx, inbox) = mpsc::channel(INBOX);
        {
            let mut routes = self.inner.routes();
            if routes.contains_key(&id) {
                return Err(IpcError::Malformed("agent reused a session ID"));
            }
            routes.insert(id, tx);
        }
        Ok(LocalSession {
            id,
            target: target.as_str().to_owned(),
            inner: self.inner.clone(),
            inbox,
            requested: false,
            finished: false,
        })
    }
}

/// Hands agent events to their sessions until the connection ends.
async fn dispatch(inner: std::sync::Weak<Inner>, mut events: mpsc::Receiver<Body>) {
    while let Some(body) = events.recv().await {
        let Some(inner) = inner.upgrade() else {
            return;
        };
        let (sid, msg) = match body {
            Body::Status(s) => {
                inner.status.send_replace(Some(s));
                continue;
            }
            Body::AuthSettings(s) => {
                inner.auth.send_replace(Some(s));
                continue;
            }
            Body::PeerIn(env) => (env.session_id.clone(), Inbound::Envelope(env)),
            Body::TurnCredentials(t) => (t.session_id.clone(), Inbound::Turn(t)),
            Body::Error(e) => (e.session_id.clone(), Inbound::Error(e)),
            _ => {
                tracing::debug!("agent event ignored");
                continue;
            }
        };
        let Ok(sid) = SessionId::from_bytes(&sid) else {
            tracing::debug!("agent event without a session ignored");
            continue;
        };
        let mut routes = inner.routes();
        let Some(tx) = routes.get(&sid) else {
            tracing::debug!("event for an unknown session {sid:?} dropped");
            continue;
        };
        if tx.try_send(msg).is_err() {
            // Full or the session is gone: end it (its inbox closes), the
            // other sessions go on.
            tracing::warn!("session {sid:?} is not keeping up with its messages; ending it");
            routes.remove(&sid);
        }
    }
    if let Some(inner) = inner.upgrade() {
        // Every session's inbox ends with the connection.
        inner.routes().clear();
        inner.closed.send_replace(true);
    }
    tracing::info!("connection to the local agent closed");
}

/// One session opened through the agent. Dropping it without
/// [`LocalSession::close`] still hangs up and closes it (in a task).
pub struct LocalSession {
    id: SessionId,
    target: String,
    inner: Arc<Inner>,
    inbox: mpsc::Receiver<Inbound>,
    /// `ConnectRequest` went out: the agent at the other end knows the
    /// session, so leaving says so (`Hangup`).
    requested: bool,
    finished: bool,
}

impl std::fmt::Debug for LocalSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalSession")
            .field("id", &self.id)
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

impl LocalSession {
    pub fn id(&self) -> &SessionId {
        &self.id
    }

    pub fn target(&self) -> &str {
        &self.target
    }

    /// Sends one envelope to the target through the agent.
    pub async fn send(
        &mut self,
        body: peer_envelope::Body,
        piggyback: Vec<Sealed>,
    ) -> Result<(), IpcError> {
        if matches!(body, peer_envelope::Body::ConnectRequest(_)) {
            self.requested = true;
        }
        let env = PeerEnvelope {
            session_id: self.id.as_bytes().to_vec(),
            to_device_id: self.target.clone(),
            body: Some(body),
            piggyback_sealed: piggyback,
            ..Default::default()
        };
        match self.inner.client.request(Body::PeerOut(env)).await? {
            Body::Ok(_) => Ok(()),
            _ => Err(IpcError::Malformed("expected Ok")),
        }
    }

    /// The next message for this session; `None` once the connection to
    /// the agent is gone or the session fell behind.
    pub async fn recv(&mut self) -> Option<Inbound> {
        self.inbox.recv().await
    }

    /// Tells the other side (over signaling) and closes the session.
    pub async fn hang_up(mut self, reason: ErrorCode) {
        self.finished = true;
        finish(
            self.inner.clone(),
            self.id,
            &self.target,
            self.requested,
            reason,
        )
        .await;
    }

    /// Closes the session at the agent without telling the other side
    /// (it already ended, or never knew of it).
    pub async fn close(mut self) {
        self.finished = true;
        finish(
            self.inner.clone(),
            self.id,
            &self.target,
            false,
            ErrorCode::Unspecified,
        )
        .await;
    }
}

impl Drop for LocalSession {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.inner.routes().remove(&self.id);
        let (inner, id, target, requested) = (
            self.inner.clone(),
            self.id,
            self.target.clone(),
            self.requested,
        );
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                finish(inner, id, &target, requested, ErrorCode::EndedByPeer).await;
            });
        }
    }
}

async fn finish(inner: Arc<Inner>, id: SessionId, target: &str, hang_up: bool, reason: ErrorCode) {
    inner.routes().remove(&id);
    if hang_up {
        let env = PeerEnvelope {
            session_id: id.as_bytes().to_vec(),
            to_device_id: target.to_owned(),
            body: Some(peer_envelope::Body::Hangup(Hangup {
                reason: reason.into(),
            })),
            ..Default::default()
        };
        if let Err(e) = inner.client.request(Body::PeerOut(env)).await {
            tracing::debug!("session {id:?}: hangup not sent: {e}");
        }
    }
    let close = Body::CloseLocalSession(CloseLocalSession {
        session_id: id.as_bytes().to_vec(),
    });
    if let Err(e) = inner.client.request(close).await {
        tracing::debug!("session {id:?}: not closed at the agent: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rapport_ipc::IPC_VERSION;
    use rapport_ipc::frame::{read_frame, write_frame};
    use rapport_protocol::v1::{
        IpcMessage, IpcOk, IpcTier, IpcWelcome, LocalSessionOpened, SignalState,
    };
    use tokio::io::DuplexStream;

    const TARGET: &str = "12345678903";

    /// A scripted agent end of the IPC.
    struct FakeAgent(DuplexStream);

    impl FakeAgent {
        async fn read(&mut self) -> IpcMessage {
            tokio::time::timeout(Duration::from_secs(5), read_frame(&mut self.0))
                .await
                .expect("no frame in time")
                .unwrap()
                .expect("closed")
        }

        async fn write(&mut self, request_id: u64, body: Body) {
            write_frame(
                &mut self.0,
                &IpcMessage {
                    request_id,
                    body: Some(body),
                },
            )
            .await
            .unwrap();
        }

        /// Answers the next request with `body`; returns the request.
        async fn answer(&mut self, body: Body) -> Body {
            let m = self.read().await;
            self.write(m.request_id, body).await;
            m.body.unwrap()
        }

        async fn open(&mut self, sid: [u8; 16]) {
            let req = self
                .answer(Body::LocalSessionOpened(LocalSessionOpened {
                    session_id: sid.to_vec(),
                }))
                .await;
            assert!(matches!(req, Body::OpenLocalSession(o) if o.target_device_id == TARGET));
        }
    }

    async fn link() -> (AgentLink, FakeAgent) {
        let (c, a) = tokio::io::duplex(1 << 20);
        let mut agent = FakeAgent(a);
        let handshake = tokio::spawn(IpcClient::handshake(c, VersionInfo::default()));
        let hello = agent.read().await;
        agent
            .write(
                hello.request_id,
                Body::Welcome(IpcWelcome {
                    ipc_version: IPC_VERSION,
                    agent: None,
                    tier: IpcTier::LocalConfirm as i32,
                }),
            )
            .await;
        let (client, events) = handshake.await.unwrap().unwrap();
        (AgentLink::start(client, events), agent)
    }

    fn target() -> DeviceId {
        DeviceId::parse(TARGET).unwrap()
    }

    fn peer_in(sid: [u8; 16], reason: ErrorCode) -> Body {
        Body::PeerIn(PeerEnvelope {
            session_id: sid.to_vec(),
            body: Some(peer_envelope::Body::Hangup(Hangup {
                reason: reason.into(),
            })),
            ..Default::default()
        })
    }

    fn hangup_reason(m: &Inbound) -> ErrorCode {
        match m {
            Inbound::Envelope(PeerEnvelope {
                body: Some(peer_envelope::Body::Hangup(h)),
                ..
            }) => h.reason(),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn messages_go_to_their_own_session() {
        let (link, mut agent) = link().await;
        let l2 = link.clone();
        let a = tokio::spawn(async move { l2.open(&target()).await.unwrap() });
        agent.open([1; 16]).await;
        let mut a = a.await.unwrap();
        let l2 = link.clone();
        let b = tokio::spawn(async move { l2.open(&target()).await.unwrap() });
        agent.open([2; 16]).await;
        let mut b = b.await.unwrap();

        agent.write(0, peer_in([2; 16], ErrorCode::TakenOver)).await;
        agent
            .write(0, peer_in([1; 16], ErrorCode::InUseByOther))
            .await;
        agent
            .write(
                0,
                Body::Error(ProtoError {
                    code: ErrorCode::PeerOffline as i32,
                    session_id: vec![1; 16],
                    ..Default::default()
                }),
            )
            .await;
        // Unknown session and no session: dropped quietly.
        agent
            .write(0, peer_in([9; 16], ErrorCode::AuthFailed))
            .await;
        agent.write(0, Body::Error(ProtoError::default())).await;

        assert_eq!(
            hangup_reason(&a.recv().await.unwrap()),
            ErrorCode::InUseByOther
        );
        assert!(
            matches!(a.recv().await, Some(Inbound::Error(e)) if e.code() == ErrorCode::PeerOffline)
        );
        assert_eq!(
            hangup_reason(&b.recv().await.unwrap()),
            ErrorCode::TakenOver
        );
    }

    #[tokio::test]
    async fn status_is_watched() {
        let (link, mut agent) = link().await;
        let l2 = link.clone();
        let w = tokio::spawn(async move { l2.watch_status().await });
        assert!(matches!(
            agent.answer(Body::Ok(IpcOk {})).await,
            Body::WatchStatus(WatchStatus { on: true })
        ));
        agent
            .answer(Body::Status(AgentStatus {
                signal: SignalState::Online as i32,
                device_id: "98765432109".into(),
                ..Default::default()
            }))
            .await;
        assert_eq!(w.await.unwrap().unwrap().device_id, "98765432109");
        let mut st = link.status();
        agent
            .write(
                0,
                Body::Status(AgentStatus {
                    signal: SignalState::Offline as i32,
                    ..Default::default()
                }),
            )
            .await;
        st.wait_for(|s| {
            s.as_ref()
                .is_some_and(|s| s.signal() == SignalState::Offline)
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_session_that_falls_behind_is_ended_alone() {
        let (link, mut agent) = link().await;
        let l2 = link.clone();
        let a = tokio::spawn(async move { l2.open(&target()).await.unwrap() });
        agent.open([1; 16]).await;
        let mut slow = a.await.unwrap();
        let l2 = link.clone();
        let b = tokio::spawn(async move { l2.open(&target()).await.unwrap() });
        agent.open([2; 16]).await;
        let mut other = b.await.unwrap();

        for _ in 0..=INBOX {
            agent
                .write(0, peer_in([1; 16], ErrorCode::AuthFailed))
                .await;
        }
        agent.write(0, peer_in([2; 16], ErrorCode::TakenOver)).await;
        assert_eq!(
            hangup_reason(&other.recv().await.unwrap()),
            ErrorCode::TakenOver
        );
        // The slow one gets what fitted, then its inbox ends.
        for _ in 0..INBOX {
            assert!(slow.recv().await.is_some());
        }
        assert!(slow.recv().await.is_none());
    }

    #[tokio::test]
    async fn hang_up_and_drop_close_the_session_at_the_agent() {
        let (link, mut agent) = link().await;
        let l2 = link.clone();
        let a = tokio::spawn(async move { l2.open(&target()).await.unwrap() });
        agent.open([1; 16]).await;
        let mut s = a.await.unwrap();

        // After the request, hanging up tells the other side first.
        let t = tokio::spawn(async move {
            s.send(peer_envelope::Body::ConnectRequest(vec![1]), Vec::new())
                .await
                .unwrap();
            s
        });
        assert!(matches!(
            agent.answer(Body::Ok(IpcOk {})).await,
            Body::PeerOut(PeerEnvelope { body: Some(peer_envelope::Body::ConnectRequest(_)), ref to_device_id, .. }) if to_device_id == TARGET
        ));
        let s = t.await.unwrap();
        let t = tokio::spawn(s.hang_up(ErrorCode::IdentityChanged));
        let Body::PeerOut(env) = agent.answer(Body::Ok(IpcOk {})).await else {
            panic!("no hangup")
        };
        assert!(
            matches!(env.body, Some(peer_envelope::Body::Hangup(h)) if h.reason() == ErrorCode::IdentityChanged)
        );
        assert!(matches!(
            agent.answer(Body::Ok(IpcOk {})).await,
            Body::CloseLocalSession(c) if c.session_id == vec![1; 16]
        ));
        t.await.unwrap();

        // Dropped without a request: closed only.
        let l2 = link.clone();
        let a = tokio::spawn(async move { l2.open(&target()).await.unwrap() });
        agent.open([2; 16]).await;
        drop(a.await.unwrap());
        assert!(matches!(
            agent.answer(Body::Ok(IpcOk {})).await,
            Body::CloseLocalSession(c) if c.session_id == vec![2; 16]
        ));
    }

    #[tokio::test]
    async fn the_end_of_the_connection_ends_every_session() {
        let (link, mut agent) = link().await;
        let l2 = link.clone();
        let a = tokio::spawn(async move { l2.open(&target()).await.unwrap() });
        agent.open([1; 16]).await;
        let mut s = a.await.unwrap();
        drop(agent);
        assert!(s.recv().await.is_none());
        link.closed().await;
        assert!(link.is_closed());
    }

    #[tokio::test]
    async fn a_cancelled_open_closes_the_session_it_got() {
        let (link, mut agent) = link().await;
        let l2 = link.clone();
        let a = tokio::spawn(async move { l2.open(&target()).await });
        let req = agent.read().await;
        assert!(matches!(req.body, Some(Body::OpenLocalSession(_))));
        a.abort();
        let _ = a.await;
        agent
            .write(
                req.request_id,
                Body::LocalSessionOpened(LocalSessionOpened {
                    session_id: vec![3; 16],
                }),
            )
            .await;
        assert!(matches!(
            agent.answer(Body::Ok(IpcOk {})).await,
            Body::CloseLocalSession(c) if c.session_id == vec![3; 16]
        ));
    }

    #[test]
    fn turn_credentials_are_not_printed() {
        let t = Inbound::Turn(TurnCredentials {
            password: "turn-secret".into(),
            ..Default::default()
        });
        assert_eq!(format!("{t:?}"), "Turn([REDACTED])");
    }

    #[test]
    fn retry_backs_off_to_ten_seconds() {
        let d: Vec<u64> = (0..6).map(|n| retry_delay(n).as_secs()).collect();
        assert_eq!(d, vec![2, 4, 8, 10, 10, 10]);
    }
}
