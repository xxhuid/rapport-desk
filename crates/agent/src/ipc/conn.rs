//! One client connection (`docs/stage2-ipc-design.md` §4.3, §6.1):
//! handshake, the checks that need no shared state, and writing.
//!
//! Reading runs in its own task, so a frame is never cut off by `select!`.
//! Writing has a time limit, so a client that stops reading cannot stall
//! this task; the hub disconnects one whose queue fills up.

use std::time::{Duration, Instant};

use rapport_ipc::IPC_VERSION;
use rapport_ipc::frame::{FRAME_TIMEOUT, read_frame, write_frame};
use rapport_ipc::message::{
    check_peer_out, error_reply, is_settings, required_tier, sent_by_client, session_id,
    tier_allows, wipe_secrets,
};
use rapport_protocol::device_id::DeviceId;
use rapport_protocol::v1::{
    ErrorCode, GetAuthSettings, IpcMessage, IpcOk, IpcTier, IpcWelcome, OpenLocalSession,
    VersionInfo, ipc_message::Body,
};
use tokio::sync::{mpsc, watch};

use super::{Bucket, Duplex, OUT_QUEUE, ToHub};
use crate::router::LocalId;
use crate::settings::Settings;
use rapport_protocol::v1::AgentStatus;
use std::sync::Arc;

/// The client must say hello this soon after connecting (design §6.2).
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
/// Requests one connection may hand to the main loop (every forwarded
/// request, not only `peer_out`: each costs the main loop a turn; IPC
/// security review L3). The device-wide limit for `peer_out` is in the hub.
pub const FORWARD_BURST: f64 = 40.0;
pub const FORWARD_PER_S: f64 = 20.0;

/// What to do with one message from the client.
#[derive(Debug, PartialEq)]
enum Step {
    Reply(IpcMessage),
    Forward(u64, Body),
    /// For the settings service (design 2.7).
    Settings(u64, Body),
    Status(u64),
    Watch(u64, bool),
    Ignore,
    /// Malformed: close the connection (design §4.3).
    Close(&'static str),
}

fn check(msg: IpcMessage, tier: IpcTier, bucket: &mut Bucket, now: Instant) -> Step {
    let rid = msg.request_id;
    let Some(body) = msg.body else {
        // From a newer client: not malformed, just unknown.
        return if rid == 0 {
            Step::Ignore
        } else {
            Step::Reply(error_reply(
                rid,
                ErrorCode::UnexpectedMessage,
                "unknown message",
            ))
        };
    };
    if matches!(body, Body::Hello(_)) {
        return Step::Close("second hello");
    }
    if rid == 0 {
        discard(body);
        return Step::Close("request without an ID");
    }
    if !sent_by_client(&body) {
        discard(body);
        return Step::Reply(error_reply(
            rid,
            ErrorCode::UnexpectedMessage,
            "the agent sends this message",
        ));
    }
    if !tier_allows(tier, required_tier(&body)) {
        discard(body);
        return Step::Reply(error_reply(rid, ErrorCode::PermissionDenied, ""));
    }
    if is_settings(&body) {
        // Every settings request costs a turn of the bucket too; changes
        // are further limited by the current-password lockout.
        return if bucket.take(now) {
            Step::Settings(rid, body)
        } else {
            discard(body);
            Step::Reply(error_reply(rid, ErrorCode::RateLimited, ""))
        };
    }
    let step = match body {
        Body::GetStatus(_) => return Step::Status(rid),
        Body::WatchStatus(w) => return Step::Watch(rid, w.on),
        Body::OpenLocalSession(o) => match DeviceId::parse(&o.target_device_id) {
            // The canonical form, as the signaling server writes it.
            Ok(d) => Step::Forward(
                rid,
                Body::OpenLocalSession(OpenLocalSession {
                    target_device_id: d.as_str().to_owned(),
                }),
            ),
            Err(_) => Step::Close("bad device ID"),
        },
        Body::CloseLocalSession(ref c) if session_id(&c.session_id).is_some() => {
            Step::Forward(rid, body)
        }
        Body::EndSession(ref e) if session_id(&e.session_id).is_some() => Step::Forward(rid, body),
        Body::CloseLocalSession(_) | Body::EndSession(_) => Step::Close("bad session ID"),
        Body::PeerOut(mut env) => match check_peer_out(&mut env) {
            Ok(()) => Step::Forward(rid, Body::PeerOut(env)),
            Err(code) => Step::Reply(error_reply(rid, code, "")),
        },
        _ => Step::Reply(error_reply(rid, ErrorCode::UnexpectedMessage, "")),
    };
    if matches!(step, Step::Forward(..)) && !bucket.take(now) {
        return Step::Reply(error_reply(rid, ErrorCode::RateLimited, ""));
    }
    step
}

/// Drops a refused request, wiping any secret it carries (design 2.7 §3).
fn discard(body: Body) {
    wipe_secrets(&mut IpcMessage {
        request_id: 0,
        body: Some(body),
    });
}

fn status_msg(request_id: u64, status: &watch::Receiver<AgentStatus>) -> IpcMessage {
    IpcMessage {
        request_id,
        body: Some(Body::Status(status.borrow().clone())),
    }
}

/// Runs a settings request on the settings service's blocking thread and
/// queues the reply on `tx`. Never on this task: the service holds a lock
/// across Argon2id and reads the secret store, which would stall a runtime
/// worker.
fn spawn_settings(
    settings: &Arc<Settings>,
    tx: &mpsc::Sender<IpcMessage>,
    request_id: u64,
    body: Body,
    elevated: bool,
) {
    let (s, tx) = (settings.clone(), tx.clone());
    tokio::spawn(async move {
        let body = match s.request(body, elevated).await {
            Ok(b) => b,
            Err(e) => Body::Error(e),
        };
        let msg = IpcMessage {
            request_id,
            body: Some(body),
        };
        // Wiped after writing (in `serve`), or here if the connection is
        // already gone.
        if let Err(mpsc::error::SendError(mut m)) = tx.send(msg).await {
            wipe_secrets(&mut m);
        }
    });
}

/// What one connection works with besides its stream.
pub struct ConnContext {
    pub tier: IpcTier,
    /// The client's token is elevated (UAC).
    pub elevated: bool,
    pub id: LocalId,
    pub hub: mpsc::Sender<ToHub>,
    pub status: watch::Receiver<AgentStatus>,
    pub version: VersionInfo,
    /// `None`: settings unavailable (tests without them).
    pub settings: Option<Arc<Settings>>,
}

/// Serves one connection until either side ends it.
pub async fn serve(stream: Box<dyn Duplex>, ctx: ConnContext) {
    let ConnContext {
        tier,
        elevated,
        id,
        hub,
        mut status,
        version,
        settings,
    } = ctx;
    let (mut rd, mut wr) = tokio::io::split(stream);

    let hello = match tokio::time::timeout(HELLO_TIMEOUT, read_frame(&mut rd)).await {
        Ok(Ok(Some(m))) => m,
        Ok(Ok(None)) => return,
        Ok(Err(e)) => {
            tracing::info!("local IPC client #{}: {e}", id.0);
            return;
        }
        Err(_) => {
            tracing::info!("local IPC client #{}: no hello in time", id.0);
            return;
        }
    };
    let rid = hello.request_id;
    let Some(Body::Hello(h)) = hello.body else {
        tracing::info!("local IPC client #{}: first message is not a hello", id.0);
        return;
    };
    let reply = if h.ipc_version == IPC_VERSION {
        IpcMessage {
            request_id: rid,
            body: Some(Body::Welcome(IpcWelcome {
                ipc_version: IPC_VERSION,
                agent: Some(version),
                tier: tier.into(),
            })),
        }
    } else {
        error_reply(
            rid,
            ErrorCode::ProtocolUnsupported,
            &format!("IPC version {} not supported", h.ipc_version),
        )
    };
    let welcomed = matches!(reply.body, Some(Body::Welcome(_)));
    if write_frame(&mut wr, &reply).await.is_err() || !welcomed {
        return;
    }

    let (out_tx, mut out) = mpsc::channel(OUT_QUEUE);
    // Settings replies have their own queue: a clone of `out_tx` would keep
    // `out` open after the hub dropped this connection.
    let (own_out, mut settings_out) = mpsc::channel::<IpcMessage>(OUT_QUEUE);
    if hub.send(ToHub::Open { id, out: out_tx }).await.is_err() {
        return;
    }
    let mut settings_changed = settings.as_ref().map(|s| s.subscribe());
    let (in_tx, mut incoming) = mpsc::channel(16);
    let reader = tokio::spawn(async move {
        loop {
            let r = read_frame(&mut rd).await;
            let last = !matches!(r, Ok(Some(_)));
            if in_tx.send(r).await.is_err() || last {
                break;
            }
        }
    });

    let mut watching = false;
    let mut bucket = Bucket::new(FORWARD_BURST, FORWARD_PER_S, Instant::now());
    let why = loop {
        let msg = tokio::select! {
            r = incoming.recv() => match r {
                Some(Ok(Some(m))) => match check(m, tier, &mut bucket, Instant::now()) {
                    Step::Reply(m) => Some(m),
                    Step::Status(rid) => Some(status_msg(rid, &status)),
                    Step::Watch(rid, on) => {
                        watching = on;
                        // The next change is news; the client asks for the
                        // current state with `get_status`.
                        status.mark_unchanged();
                        if let Some(rx) = &mut settings_changed {
                            rx.mark_unchanged();
                        }
                        Some(IpcMessage { request_id: rid, body: Some(Body::Ok(IpcOk {})) })
                    }
                    Step::Forward(request_id, body) => {
                        tracing::debug!("local IPC client #{}: request {request_id}", id.0);
                        if hub.send(ToHub::Request { id, request_id, body: Box::new(body) }).await.is_err() {
                            break "agent stopping".to_owned();
                        }
                        None
                    }
                    Step::Settings(request_id, body) => match &settings {
                        Some(s) => {
                            spawn_settings(s, &own_out, request_id, body, elevated);
                            None
                        }
                        None => {
                            discard(body);
                            Some(error_reply(request_id, ErrorCode::NotAllowed, "no settings"))
                        }
                    },
                    Step::Ignore => None,
                    Step::Close(why) => break why.to_owned(),
                },
                Some(Ok(None)) | None => break "closed by the client".to_owned(),
                Some(Err(e)) => break e.to_string(),
            },
            o = out.recv() => match o {
                Some(m) => Some(m),
                None => break "dropped by the agent".to_owned(),
            },
            // Never `None`: `own_out` lives as long as this loop.
            Some(m) = settings_out.recv() => Some(m),
            r = status.changed(), if watching => match r {
                Ok(()) => {
                    status.mark_unchanged();
                    Some(status_msg(0, &status))
                }
                Err(_) => break "agent stopping".to_owned(),
            },
            r = async {
                match &mut settings_changed {
                    Some(rx) => rx.changed().await,
                    None => std::future::pending().await,
                }
            }, if watching => match (r, &settings) {
                (Ok(()), Some(s)) => {
                    let get = Body::GetAuthSettings(GetAuthSettings {});
                    spawn_settings(s, &own_out, 0, get, elevated);
                    None
                }
                _ => {
                    settings_changed = None;
                    None
                }
            },
        };
        if let Some(mut m) = msg {
            let written = tokio::time::timeout(FRAME_TIMEOUT, write_frame(&mut wr, &m)).await;
            wipe_secrets(&mut m);
            match written {
                Ok(Ok(())) => {}
                Ok(Err(e)) => break e.to_string(),
                Err(_) => break "client does not read".to_owned(),
            }
        }
    };
    tracing::debug!("local IPC client #{}: {why}", id.0);
    reader.abort();
    let _ = hub.send(ToHub::Closed(id)).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use rapport_protocol::v1::{
        CloseLocalSession, EndSession, GetStatus, IpcHello, PeerEnvelope, WatchStatus,
        peer_envelope,
    };

    fn req(id: u64, body: Body) -> IpcMessage {
        IpcMessage {
            request_id: id,
            body: Some(body),
        }
    }

    fn code(step: Step) -> ErrorCode {
        match step {
            Step::Reply(IpcMessage {
                body: Some(Body::Error(e)),
                ..
            }) => e.code(),
            other => panic!("not an error reply: {other:?}"),
        }
    }

    #[test]
    fn checks_without_state() {
        let now = Instant::now();
        let mut b = Bucket::new(FORWARD_BURST, FORWARD_PER_S, now);
        let t = IpcTier::Normal;
        assert_eq!(
            check(req(1, Body::GetStatus(GetStatus {})), t, &mut b, now),
            Step::Status(1)
        );
        assert_eq!(
            check(
                req(2, Body::WatchStatus(WatchStatus { on: true })),
                t,
                &mut b,
                now
            ),
            Step::Watch(2, true)
        );
        // Unknown messages: kept; requests without ID, second hello: closed.
        assert_eq!(check(IpcMessage::default(), t, &mut b, now), Step::Ignore);
        assert_eq!(
            code(check(
                IpcMessage {
                    request_id: 3,
                    body: None
                },
                t,
                &mut b,
                now
            )),
            ErrorCode::UnexpectedMessage
        );
        assert!(matches!(
            check(req(0, Body::GetStatus(GetStatus {})), t, &mut b, now),
            Step::Close(_)
        ));
        assert!(matches!(
            check(req(4, Body::Hello(IpcHello::default())), t, &mut b, now),
            Step::Close(_)
        ));
        // Messages only the agent sends.
        assert_eq!(
            code(check(
                req(5, Body::PeerIn(PeerEnvelope::default())),
                t,
                &mut b,
                now
            )),
            ErrorCode::UnexpectedMessage
        );
        // Tier.
        let end = Body::EndSession(EndSession {
            session_id: vec![1; 16],
        });
        assert_eq!(
            code(check(req(6, end.clone()), t, &mut b, now)),
            ErrorCode::PermissionDenied
        );
        assert!(matches!(
            check(req(6, end), IpcTier::LocalConfirm, &mut b, now),
            Step::Forward(6, Body::EndSession(_))
        ));
        // Field formats close the connection.
        let bad = Body::CloseLocalSession(CloseLocalSession {
            session_id: vec![1; 3],
        });
        assert!(matches!(check(req(7, bad), t, &mut b, now), Step::Close(_)));
        let bad = Body::OpenLocalSession(OpenLocalSession {
            target_device_id: "123".into(),
        });
        assert!(matches!(check(req(8, bad), t, &mut b, now), Step::Close(_)));
        let good = Body::OpenLocalSession(OpenLocalSession {
            target_device_id: "123 4567 8903".into(),
        });
        assert_eq!(
            check(req(9, good), t, &mut b, now),
            Step::Forward(
                9,
                Body::OpenLocalSession(OpenLocalSession {
                    target_device_id: "12345678903".into()
                })
            )
        );
    }

    fn ke1() -> Body {
        Body::PeerOut(PeerEnvelope {
            session_id: vec![1; 16],
            to_device_id: "12345678903".into(),
            from_device_id: "spoofed".into(),
            body: Some(peer_envelope::Body::OpaqueKe1(vec![1])),
            ..Default::default()
        })
    }

    #[test]
    fn forwarded_requests_are_checked_and_rate_limited() {
        let now = Instant::now();
        let mut b = Bucket::new(FORWARD_BURST, FORWARD_PER_S, now);
        let t = IpcTier::Normal;
        match check(req(1, ke1()), t, &mut b, now) {
            Step::Forward(1, Body::PeerOut(env)) => assert!(env.from_device_id.is_empty()),
            other => panic!("{other:?}"),
        }
        let accept = Body::PeerOut(PeerEnvelope {
            session_id: vec![1; 16],
            body: Some(peer_envelope::Body::ConnectAccept(vec![1])),
            ..Default::default()
        });
        assert_eq!(
            code(check(req(2, accept), t, &mut b, now)),
            ErrorCode::UnexpectedMessage
        );
        // Refused requests cost nothing; status requests neither.
        for i in 0..100 {
            let r = check(req(3 + i, Body::GetStatus(GetStatus {})), t, &mut b, now);
            assert_eq!(r, Step::Status(3 + i));
        }
        // The burst minus the one above, mixing kinds, then the limit.
        let open = || {
            Body::OpenLocalSession(OpenLocalSession {
                target_device_id: "12345678903".into(),
            })
        };
        for i in 0..39 {
            let body = if i % 2 == 0 { ke1() } else { open() };
            let r = check(req(200 + i, body), t, &mut b, now);
            assert!(matches!(r, Step::Forward(..)));
        }
        let r = check(req(300, open()), t, &mut b, now);
        assert_eq!(code(r), ErrorCode::RateLimited);
        assert_eq!(
            code(check(req(301, ke1()), t, &mut b, now)),
            ErrorCode::RateLimited
        );
        // 50 ms later: one more.
        let later = now + Duration::from_millis(50);
        let r = check(req(302, ke1()), t, &mut b, later);
        assert!(matches!(r, Step::Forward(..)));
        assert_eq!(
            code(check(req(303, ke1()), t, &mut b, later)),
            ErrorCode::RateLimited
        );
    }
}
