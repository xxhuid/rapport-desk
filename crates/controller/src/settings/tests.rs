use super::*;
use rapport_ipc::frame::{read_frame, write_frame};
use rapport_ipc::{IPC_VERSION, IpcClient};
use rapport_protocol::v1::{
    Error as ProtoError, IpcMessage, IpcOk, IpcTier, IpcWelcome, RecoveryCodes, TotpPending,
    VersionInfo,
};
use tokio::io::DuplexStream;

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
        let msg = IpcMessage {
            request_id,
            body: Some(body),
        };
        write_frame(&mut self.0, &msg).await.unwrap();
    }

    async fn answer(&mut self, body: Body) -> Body {
        let m = self.read().await;
        self.write(m.request_id, body).await;
        m.body.unwrap()
    }
}

async fn link() -> (AgentLink, FakeAgent) {
    let (c, a) = tokio::io::duplex(1 << 20);
    let mut agent = FakeAgent(a);
    let handshake = tokio::spawn(IpcClient::handshake(c, VersionInfo::default()));
    let hello = agent.read().await;
    let welcome = Body::Welcome(IpcWelcome {
        ipc_version: IPC_VERSION,
        agent: None,
        tier: IpcTier::LocalConfirm as i32,
    });
    agent.write(hello.request_id, welcome).await;
    let (client, events) = handshake.await.unwrap().unwrap();
    (AgentLink::start(client, events), agent)
}

fn pw(s: &str) -> Password {
    Password::new(s.into())
}

#[tokio::test]
async fn password_requests_carry_both_fields_and_refusals_keep_their_args() {
    let (link, mut agent) = link().await;
    let l = link.clone();
    let task = tokio::spawn(async move {
        l.set_password(Some(&pw("old one")), &pw("e\u{301}tait new"))
            .await
    });
    let req = agent
        .answer(Body::Error(ProtoError {
            code: ErrorCode::PasswordRejected as i32,
            args: [
                ("rule".into(), "too_weak".into()),
                ("score".into(), "2".into()),
            ]
            .into(),
            ..Default::default()
        }))
        .await;
    let Body::SetPassword(sp) = req else {
        panic!("not SetPassword")
    };
    assert_eq!(sp.current_password, "old one");
    // NFC on this side too (protocol §6.3.1).
    assert_eq!(sp.new_password, "\u{e9}tait new");
    let Err(SettingsError::Refused(r)) = task.await.unwrap() else {
        panic!("not refused")
    };
    assert_eq!(r.code, ErrorCode::PasswordRejected);
    assert_eq!(r.arg("rule"), Some("too_weak"));
    assert_eq!(r.arg_u32("score"), Some(2));

    // No current password: the field stays empty.
    let l = link.clone();
    let task = tokio::spawn(async move { l.set_password(None, &pw("a new password")).await });
    let req = agent.answer(Body::Ok(IpcOk {})).await;
    assert!(matches!(req, Body::SetPassword(sp) if sp.current_password.is_empty()));
    task.await.unwrap().unwrap();

    // An empty new password never leaves this side.
    assert!(matches!(
        link.set_password(None, &pw("")).await,
        Err(SettingsError::Refused(Refusal {
            code: ErrorCode::PasswordRejected,
            ..
        }))
    ));
}

#[tokio::test]
async fn totp_setup_round_trip() {
    let (link, mut agent) = link().await;
    let l = link.clone();
    let task = tokio::spawn(async move { l.totp_begin(&pw("current")).await });
    let req = agent
        .answer(Body::TotpPending(TotpPending {
            pending_id: vec![7; 16],
            otpauth_uri: "otpauth://totp/x?secret=ABC".into(),
            expires_at_s: 1_000,
        }))
        .await;
    assert!(matches!(req, Body::TotpBegin(b) if b.current_password == "current"));
    let setup = task.await.unwrap().unwrap();
    assert_eq!(setup.pending_id, [7; 16]);
    assert_eq!(setup.uri.as_str(), "otpauth://totp/x?secret=ABC");
    assert!(!format!("{setup:?}").contains("secret"));

    let l = link.clone();
    let task = tokio::spawn(async move { l.totp_confirm(&[7; 16], "123456").await });
    let req = agent
        .answer(Body::RecoveryCodes(RecoveryCodes {
            codes: vec!["AAAAA-BBBBB".into(), "CCCCC-DDDDD".into()],
        }))
        .await;
    assert!(matches!(req, Body::TotpConfirm(c) if c.code == "123456" && c.pending_id == [7; 16]));
    let codes = task.await.unwrap().unwrap();
    assert_eq!(codes.0.len(), 2);
    assert!(!format!("{codes:?}").contains("AAAAA"));

    // A pending ID of the wrong length is not trusted.
    let l = link.clone();
    let task = tokio::spawn(async move { l.totp_begin(&pw("current")).await });
    agent
        .answer(Body::TotpPending(TotpPending {
            pending_id: vec![7; 3],
            ..Default::default()
        }))
        .await;
    assert!(matches!(
        task.await.unwrap(),
        Err(SettingsError::Unexpected)
    ));
}

#[tokio::test]
async fn settings_are_read_and_pushed() {
    let (link, mut agent) = link().await;
    let mut events = link.auth_settings_events();
    let l = link.clone();
    let task = tokio::spawn(async move { l.auth_settings().await });
    agent
        .answer(Body::AuthSettings(AuthSettings {
            password_set: true,
            ..Default::default()
        }))
        .await;
    assert!(task.await.unwrap().unwrap().password_set);
    assert!(events.borrow_and_update().as_ref().unwrap().password_set);

    // An event (request ID 0) updates the same watch.
    agent
        .write(
            0,
            Body::AuthSettings(AuthSettings {
                password_set: true,
                totp_enabled: true,
                ..Default::default()
            }),
        )
        .await;
    tokio::time::timeout(Duration::from_secs(5), events.changed())
        .await
        .unwrap()
        .unwrap();
    assert!(events.borrow().as_ref().unwrap().totp_enabled);
}

#[tokio::test]
async fn an_unexpected_reply_is_an_error() {
    let (link, mut agent) = link().await;
    let l = link.clone();
    let task = tokio::spawn(async move { l.totp_disable(&pw("current")).await });
    agent
        .answer(Body::RecoveryCodes(RecoveryCodes {
            codes: vec!["AAAAA-BBBBB".into()],
        }))
        .await;
    assert!(matches!(
        task.await.unwrap(),
        Err(SettingsError::Unexpected)
    ));
}
