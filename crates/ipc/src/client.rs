//! The controller's side of the connection (design §4.2).
//!
//! [`IpcClient::handshake`] sends `IpcHello` and waits for `IpcWelcome`;
//! after that, [`IpcClient::request`] sends a request and waits for the
//! reply with the same `request_id`, several at a time if wanted. Events
//! (`request_id` 0: status, `peer_in`, `turn_credentials`) arrive on the
//! receiver returned by the handshake, which ends when the connection does.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rapport_protocol::v1::{
    ErrorCode, IpcHello, IpcMessage, IpcWelcome, VersionInfo, ipc_message::Body,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};

use crate::frame::{read_frame, write_frame};
use crate::{IPC_VERSION, IpcError, PeerCheck, pipe};

/// How long the agent has to answer `IpcHello` and each request.
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
/// Events waiting to be read before the reader stops reading the pipe
/// (the agent then disconnects a client that does not keep up).
const EVENT_QUEUE: usize = 256;

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<Body>>>>;

#[derive(Debug)]
pub struct IpcClient {
    out: mpsc::Sender<IpcMessage>,
    pending: Pending,
    next_id: AtomicU64,
    welcome: IpcWelcome,
}

/// Opens the agent's pipe `name`, checks the program serving it, and does
/// the handshake.
pub async fn connect(
    name: &str,
    check: &dyn PeerCheck,
    client: VersionInfo,
) -> Result<(IpcClient, mpsc::Receiver<Body>), IpcError> {
    let (stream, agent) = pipe::connect(name).await?;
    check.check(&agent).map_err(IpcError::PeerRejected)?;
    IpcClient::handshake(stream, client).await
}

fn lock(p: &Pending) -> std::sync::MutexGuard<'_, HashMap<u64, oneshot::Sender<Body>>> {
    p.lock().unwrap_or_else(|e| e.into_inner())
}

/// Wipes the secrets of a reply nobody will read.
fn wipe_body(body: Body) {
    let mut msg = IpcMessage {
        request_id: 0,
        body: Some(body),
    };
    crate::message::wipe_secrets(&mut msg);
}

impl IpcClient {
    pub async fn handshake<S>(
        mut stream: S,
        client: VersionInfo,
    ) -> Result<(Self, mpsc::Receiver<Body>), IpcError>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
        S: Unpin,
    {
        let hello = IpcMessage {
            request_id: 1,
            body: Some(Body::Hello(IpcHello {
                ipc_version: IPC_VERSION,
                client: Some(client),
            })),
        };
        write_frame(&mut stream, &hello).await?;
        let reply = tokio::time::timeout(REPLY_TIMEOUT, read_frame(&mut stream))
            .await
            .map_err(|_| IpcError::Timeout)??
            .ok_or(IpcError::Closed)?;
        let welcome = match reply {
            IpcMessage {
                request_id: 1,
                body: Some(Body::Welcome(w)),
            } => w,
            IpcMessage {
                request_id: 1,
                body: Some(Body::Error(e)),
            } => return Err(IpcError::Refused(e.code())),
            _ => return Err(IpcError::Malformed("expected IpcWelcome")),
        };
        if welcome.ipc_version != IPC_VERSION {
            return Err(IpcError::Version(welcome.ipc_version));
        }

        let (mut rd, mut wr) = tokio::io::split(stream);
        let (out, mut out_rx) = mpsc::channel::<IpcMessage>(64);
        let (events_tx, events) = mpsc::channel(EVENT_QUEUE);
        let pending: Pending = Arc::default();

        tokio::spawn(async move {
            while let Some(mut msg) = out_rx.recv().await {
                let written = write_frame(&mut wr, &msg).await;
                // Settings requests carry passwords (task 2.7).
                crate::message::wipe_secrets(&mut msg);
                if let Err(e) = written {
                    tracing::debug!("IPC write failed: {e}");
                    break;
                }
            }
            // Requests still queued when the pipe broke.
            while let Ok(mut msg) = out_rx.try_recv() {
                crate::message::wipe_secrets(&mut msg);
            }
        });
        let reader_pending = pending.clone();
        tokio::spawn(async move {
            loop {
                let msg = match read_frame(&mut rd).await {
                    Ok(Some(m)) => m,
                    Ok(None) => break,
                    Err(e) => {
                        tracing::debug!("IPC read failed: {e}");
                        break;
                    }
                };
                let Some(body) = msg.body else {
                    // Newer agent, message we don't know: ignore.
                    continue;
                };
                if msg.request_id == 0 {
                    // A dropped receiver just means nobody listens.
                    let _ = events_tx.send(body).await;
                } else if let Some(tx) = lock(&reader_pending).remove(&msg.request_id) {
                    // The caller gave up (timed out) just now.
                    if let Err(body) = tx.send(body) {
                        wipe_body(body);
                    }
                } else {
                    // A late reply may carry secrets (TOTP URI, recovery codes).
                    wipe_body(body);
                    tracing::debug!("IPC reply to an unknown request dropped");
                }
            }
            // Ends every request still waiting: their senders drop here.
            lock(&reader_pending).clear();
        });

        Ok((
            Self {
                out,
                pending,
                next_id: AtomicU64::new(2),
                welcome,
            },
            events,
        ))
    }

    pub fn welcome(&self) -> &IpcWelcome {
        &self.welcome
    }

    /// Sends `body` and waits for its reply. An `Error` reply becomes
    /// [`IpcError::Refused`].
    pub async fn request(&self, body: Body) -> Result<Body, IpcError> {
        match self.call(body, REPLY_TIMEOUT).await? {
            Body::Error(e) => Err(IpcError::Refused(match e.code() {
                ErrorCode::Unspecified => ErrorCode::Internal,
                c => c,
            })),
            other => Ok(other),
        }
    }

    /// Sends `body` and waits up to `timeout` for its reply, which is
    /// returned as it came, an `Error` included (its `args` explain a
    /// refused setting, task 2.7).
    pub async fn call(&self, body: Body, timeout: Duration) -> Result<Body, IpcError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        lock(&self.pending).insert(id, tx);
        let sent = self
            .out
            .send(IpcMessage {
                request_id: id,
                body: Some(body),
            })
            .await;
        if let Err(mpsc::error::SendError(mut msg)) = sent {
            crate::message::wipe_secrets(&mut msg);
            lock(&self.pending).remove(&id);
            return Err(IpcError::Closed);
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(b)) => Ok(b),
            Ok(Err(_)) => Err(IpcError::Closed),
            Err(_) => {
                lock(&self.pending).remove(&id);
                Err(IpcError::Timeout)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::error_reply;
    use rapport_protocol::v1::{
        AgentStatus, GetStatus, IpcOk, IpcTier, OpenLocalSession, SignalState,
    };
    use tokio::io::DuplexStream;

    fn version() -> VersionInfo {
        VersionInfo {
            client_version: "0.2.0".into(),
            ..Default::default()
        }
    }

    fn welcome(id: u64, v: u32) -> IpcMessage {
        IpcMessage {
            request_id: id,
            body: Some(Body::Welcome(IpcWelcome {
                ipc_version: v,
                agent: None,
                tier: IpcTier::LocalConfirm as i32,
            })),
        }
    }

    /// Reads the hello, answers with `answer`.
    async fn agent_answers(
        answer: IpcMessage,
    ) -> (
        Result<(IpcClient, mpsc::Receiver<Body>), IpcError>,
        DuplexStream,
    ) {
        let (c, mut a) = tokio::io::duplex(1 << 20);
        let agent = tokio::spawn(async move {
            let hello = read_frame(&mut a).await.unwrap().unwrap();
            assert_eq!(hello.request_id, 1);
            let Some(Body::Hello(h)) = hello.body else {
                panic!("not a hello")
            };
            assert_eq!(h.ipc_version, IPC_VERSION);
            write_frame(&mut a, &answer).await.unwrap();
            a
        });
        let r = IpcClient::handshake(c, version()).await;
        (r, agent.await.unwrap())
    }

    #[tokio::test]
    async fn handshake_outcomes() {
        let (ok, _a) = agent_answers(welcome(1, IPC_VERSION)).await;
        let (client, _events) = ok.unwrap();
        assert_eq!(client.welcome().tier(), IpcTier::LocalConfirm);

        let (r, _a) = agent_answers(welcome(1, IPC_VERSION + 1)).await;
        assert!(matches!(r, Err(IpcError::Version(v)) if v == IPC_VERSION + 1));
        let (r, _a) = agent_answers(error_reply(1, ErrorCode::ProtocolUnsupported, "")).await;
        assert!(matches!(
            r,
            Err(IpcError::Refused(ErrorCode::ProtocolUnsupported))
        ));
        let (r, _a) = agent_answers(welcome(2, IPC_VERSION)).await;
        assert!(matches!(r, Err(IpcError::Malformed(_))));
    }

    #[tokio::test]
    async fn replies_are_matched_to_requests_and_events_kept_apart() {
        let (ok, mut a) = agent_answers(welcome(1, IPC_VERSION)).await;
        let (client, mut events) = ok.unwrap();
        let client = Arc::new(client);

        let c1 = client.clone();
        let first = tokio::spawn(async move { c1.request(Body::GetStatus(GetStatus {})).await });
        let c2 = client.clone();
        let second = tokio::spawn(async move {
            c2.request(Body::OpenLocalSession(OpenLocalSession {
                target_device_id: "12345678903".into(),
            }))
            .await
        });
        let r1 = read_frame(&mut a).await.unwrap().unwrap();
        let r2 = read_frame(&mut a).await.unwrap().unwrap();
        assert_ne!(r1.request_id, r2.request_id);
        let (status_id, open_id) = match r1.body {
            Some(Body::GetStatus(_)) => (r1.request_id, r2.request_id),
            _ => (r2.request_id, r1.request_id),
        };
        // Answer out of order, with an event in between.
        write_frame(&mut a, &error_reply(open_id, ErrorCode::RateLimited, ""))
            .await
            .unwrap();
        write_frame(
            &mut a,
            &IpcMessage {
                request_id: 0,
                body: Some(Body::Status(AgentStatus {
                    signal: SignalState::Online as i32,
                    ..Default::default()
                })),
            },
        )
        .await
        .unwrap();
        write_frame(
            &mut a,
            &IpcMessage {
                request_id: status_id,
                body: Some(Body::Status(AgentStatus::default())),
            },
        )
        .await
        .unwrap();

        assert!(matches!(first.await.unwrap(), Ok(Body::Status(s)) if s.signal == 0));
        assert!(matches!(
            second.await.unwrap(),
            Err(IpcError::Refused(ErrorCode::RateLimited))
        ));
        assert!(
            matches!(events.recv().await, Some(Body::Status(s)) if s.signal() == SignalState::Online)
        );

        // The agent goes away: waiting requests and the event stream end.
        let c3 = client.clone();
        let waiting = tokio::spawn(async move { c3.request(Body::GetStatus(GetStatus {})).await });
        let _ = read_frame(&mut a).await.unwrap().unwrap();
        drop(a);
        assert!(matches!(waiting.await.unwrap(), Err(IpcError::Closed)));
        assert!(events.recv().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn an_unanswered_request_times_out() {
        let (ok, mut a) = agent_answers(welcome(1, IPC_VERSION)).await;
        let (client, _events) = ok.unwrap();
        let req = tokio::spawn(async move { client.request(Body::GetStatus(GetStatus {})).await });
        let _ = read_frame(&mut a).await.unwrap().unwrap();
        assert!(matches!(req.await.unwrap(), Err(IpcError::Timeout)));
        // A late reply to it is dropped quietly.
        write_frame(
            &mut a,
            &IpcMessage {
                request_id: 2,
                body: Some(Body::Ok(IpcOk {})),
            },
        )
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_agent_fails_the_handshake() {
        let (c, a) = tokio::io::duplex(1024);
        let r = IpcClient::handshake(c, version()).await;
        assert!(matches!(r, Err(IpcError::Timeout)));
        drop(a);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn connect_refuses_an_unexpected_server() {
        use crate::{ExpectedPeer, pipe::PipeListener};
        let name = format!(r"\\.\pipe\rapport-ipc-test-impostor-{}", std::process::id());
        let mut listener = PipeListener::bind(&name).unwrap();
        tokio::spawn(async move {
            let _kept = listener.accept().await;
            std::future::pending::<()>().await;
        });
        // The test binary is not rapport-agent.exe.
        let check = ExpectedPeer::sibling(
            &crate::peer::agent_exe_name(),
            vec![pipe::current_user_sid().unwrap()],
        )
        .unwrap();
        let r = connect(&name, &check, version()).await;
        assert!(matches!(r, Err(IpcError::PeerRejected(_))));
    }
}
