//! What each side may send, and the checks the agent applies to messages
//! from the controller (design §4.3, §5).
//!
//! The matches below list every message on purpose: a new message must be
//! given a direction and a tier before it compiles.

use rapport_protocol::v1::{
    Error, ErrorCode, IpcMessage, IpcTier, PeerEnvelope, ipc_message::Body, peer_envelope,
};

pub const SESSION_ID_LEN: usize = 16;

/// Messages only the controller (client) sends.
pub fn sent_by_client(body: &Body) -> bool {
    match body {
        Body::Hello(_)
        | Body::GetStatus(_)
        | Body::WatchStatus(_)
        | Body::OpenLocalSession(_)
        | Body::CloseLocalSession(_)
        | Body::PeerOut(_)
        | Body::EndSession(_)
        | Body::GetAuthSettings(_)
        | Body::SetPassword(_)
        | Body::TotpBegin(_)
        | Body::TotpConfirm(_)
        | Body::TotpCancel(_)
        | Body::TotpDisable(_)
        | Body::RegenerateRecoveryCodes(_)
        | Body::SetInviteCode(_)
        | Body::GetAuditLog(_) => true,
        Body::Welcome(_)
        | Body::Ok(_)
        | Body::Error(_)
        | Body::Status(_)
        | Body::LocalSessionOpened(_)
        | Body::PeerIn(_)
        | Body::TurnCredentials(_)
        | Body::AuthSettings(_)
        | Body::TotpPending(_)
        | Body::RecoveryCodes(_)
        | Body::AuditLogPage(_) => false,
    }
}

/// Unattended settings (design 2.7 §5): handled by the agent's settings
/// service rather than its main loop.
pub fn is_settings(body: &Body) -> bool {
    matches!(
        body,
        Body::GetAuthSettings(_)
            | Body::SetPassword(_)
            | Body::TotpBegin(_)
            | Body::TotpConfirm(_)
            | Body::TotpCancel(_)
            | Body::TotpDisable(_)
            | Body::RegenerateRecoveryCodes(_)
            | Body::SetInviteCode(_)
            | Body::GetAuditLog(_)
    )
}

/// The tier a client message needs (design §5). Agent messages need none.
pub fn required_tier(body: &Body) -> IpcTier {
    match body {
        // Changing what lets others in: only from the agent's own Windows
        // session (design 2.7 §4, stage 2).
        Body::EndSession(_)
        | Body::SetPassword(_)
        | Body::TotpBegin(_)
        | Body::TotpConfirm(_)
        | Body::TotpCancel(_)
        | Body::TotpDisable(_)
        | Body::RegenerateRecoveryCodes(_)
        | Body::SetInviteCode(_)
        // Who connected from where: only from the agent's own Windows
        // session too (audit design §5.2).
        | Body::GetAuditLog(_) => IpcTier::LocalConfirm,
        Body::GetAuthSettings(_)
        | Body::AuthSettings(_)
        | Body::TotpPending(_)
        | Body::RecoveryCodes(_)
        | Body::AuditLogPage(_)
        | Body::Hello(_)
        | Body::GetStatus(_)
        | Body::WatchStatus(_)
        | Body::OpenLocalSession(_)
        | Body::CloseLocalSession(_)
        | Body::PeerOut(_)
        | Body::Welcome(_)
        | Body::Ok(_)
        | Body::Error(_)
        | Body::Status(_)
        | Body::LocalSessionOpened(_)
        | Body::PeerIn(_)
        | Body::TurnCredentials(_) => IpcTier::Normal,
    }
}

/// Whether a connection granted `granted` may use a message needing `needed`.
pub fn tier_allows(granted: IpcTier, needed: IpcTier) -> bool {
    granted != IpcTier::Unspecified && (granted as i32) >= (needed as i32)
}

/// The tier of a verified client (design §5, stage 2): in the agent's own
/// Windows session it may confirm and end sessions; elsewhere (the same
/// user over Remote Desktop) only the normal commands.
pub fn tier_for(client_session: u32, agent_session: u32) -> IpcTier {
    if client_session == agent_session {
        IpcTier::LocalConfirm
    } else {
        IpcTier::Normal
    }
}

pub fn session_id(bytes: &[u8]) -> Option<[u8; SESSION_ID_LEN]> {
    bytes.try_into().ok()
}

/// Checks an envelope the controller wants sent, and clears the fields the
/// sender must not set (design §4.3). The caller still checks that the
/// session belongs to this connection and that `to_device_id` matches.
pub fn check_peer_out(env: &mut PeerEnvelope) -> Result<(), ErrorCode> {
    use peer_envelope::Body as P;
    let Some(body) = &env.body else {
        return Err(ErrorCode::MalformedMessage);
    };
    let controller_may_send = match body {
        P::ConnectRequest(_)
        | P::OpaqueKe1(_)
        | P::OpaqueKe3(_)
        | P::Spake2Msg(_)
        | P::Spake2Confirm(_)
        | P::DeviceAuth1(_)
        | P::DeviceAuth3(_)
        | P::Sealed(_)
        | P::Hangup(_) => true,
        P::ConnectAccept(_)
        | P::ConnectReject(_)
        | P::OpaqueKe2(_)
        | P::DeviceAuth2(_)
        | P::SessionEstablished(_) => false,
    };
    if !controller_may_send {
        return Err(ErrorCode::UnexpectedMessage);
    }
    if session_id(&env.session_id).is_none() {
        return Err(ErrorCode::MalformedMessage);
    }
    env.from_device_id.clear();
    env.peer_context = None;
    // As `SignalMessage { peer }`: field 12's one-byte key, length, body.
    use prost::Message as _;
    let n = env.encoded_len();
    if 1 + prost::length_delimiter_len(n) + n > rapport_protocol::MAX_MESSAGE_BYTES {
        return Err(ErrorCode::MalformedMessage);
    }
    Ok(())
}

/// Overwrites the secret fields of a message (passwords, the TOTP secret,
/// recovery codes, invite codes; design 2.7 §3) once it is no longer
/// needed, such as after it was written to the pipe.
pub fn wipe_secrets(msg: &mut IpcMessage) {
    use zeroize::Zeroize;
    match &mut msg.body {
        Some(Body::SetPassword(m)) => {
            m.current_password.zeroize();
            m.new_password.zeroize();
        }
        Some(Body::TotpBegin(m)) => m.current_password.zeroize(),
        Some(Body::TotpDisable(m)) => m.current_password.zeroize(),
        Some(Body::RegenerateRecoveryCodes(m)) => m.current_password.zeroize(),
        Some(Body::TotpConfirm(m)) => m.code.zeroize(),
        Some(Body::TotpPending(m)) => m.otpauth_uri.zeroize(),
        Some(Body::RecoveryCodes(m)) => m.codes.iter_mut().for_each(Zeroize::zeroize),
        Some(Body::SetInviteCode(m)) => m.invite_code.zeroize(),
        _ => {}
    }
}

/// An `Error` reply. `debug` is English diagnostics for logs only and must
/// hold no secret.
pub fn error_reply(request_id: u64, code: ErrorCode, debug: &str) -> IpcMessage {
    IpcMessage {
        request_id,
        body: Some(Body::Error(Error {
            code: code as i32,
            debug: debug.to_owned(),
            ..Default::default()
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rapport_protocol::v1::{
        ConnectReject, EndSession, GetStatus, Hangup, IpcOk, PeerContext, Sealed,
        SessionEstablished,
    };

    #[test]
    fn directions() {
        assert!(sent_by_client(&Body::GetStatus(GetStatus {})));
        assert!(sent_by_client(&Body::PeerOut(PeerEnvelope::default())));
        assert!(!sent_by_client(&Body::PeerIn(PeerEnvelope::default())));
        assert!(!sent_by_client(&Body::Ok(IpcOk {})));
    }

    #[test]
    fn tiers() {
        let end = Body::EndSession(EndSession::default());
        assert_eq!(required_tier(&end), IpcTier::LocalConfirm);
        assert!(!tier_allows(IpcTier::Normal, required_tier(&end)));
        assert!(tier_allows(IpcTier::LocalConfirm, required_tier(&end)));
        assert!(tier_allows(IpcTier::Admin, required_tier(&end)));
        let set = Body::SetPassword(rapport_protocol::v1::SetPassword::default());
        assert_eq!(required_tier(&set), IpcTier::LocalConfirm);
        assert!(sent_by_client(&set) && is_settings(&set));
        let read = Body::GetAuthSettings(rapport_protocol::v1::GetAuthSettings {});
        assert_eq!(required_tier(&read), IpcTier::Normal);
        let codes = Body::RecoveryCodes(rapport_protocol::v1::RecoveryCodes::default());
        assert!(!sent_by_client(&codes));
        let audit = Body::GetAuditLog(rapport_protocol::v1::GetAuditLog::default());
        assert_eq!(required_tier(&audit), IpcTier::LocalConfirm);
        assert!(sent_by_client(&audit) && is_settings(&audit));
        let page = Body::AuditLogPage(rapport_protocol::v1::AuditLogPage::default());
        assert!(!sent_by_client(&page));
        assert!(!is_settings(&Body::EndSession(EndSession::default())));
        assert!(!tier_allows(IpcTier::Unspecified, IpcTier::Normal));
        assert_eq!(tier_for(3, 3), IpcTier::LocalConfirm);
        assert_eq!(tier_for(2, 3), IpcTier::Normal);
    }

    fn env(body: peer_envelope::Body) -> PeerEnvelope {
        PeerEnvelope {
            session_id: vec![1; 16],
            from_device_id: "11111111117".into(),
            to_device_id: "12345678903".into(),
            body: Some(body),
            piggyback_sealed: Vec::new(),
            peer_context: Some(PeerContext::default()),
        }
    }

    #[test]
    fn peer_out_accepts_controller_messages_and_clears_sender_fields() {
        use peer_envelope::Body as P;
        for body in [
            P::ConnectRequest(vec![1, 2]),
            P::OpaqueKe1(vec![3]),
            P::Sealed(Sealed::default()),
            P::Hangup(Hangup::default()),
        ] {
            let mut e = env(body);
            assert_eq!(check_peer_out(&mut e), Ok(()));
            assert!(e.from_device_id.is_empty());
            assert!(e.peer_context.is_none());
            assert_eq!(e.to_device_id, "12345678903");
        }
    }

    #[test]
    fn peer_out_refuses_agent_messages_and_bad_envelopes() {
        use peer_envelope::Body as P;
        for body in [
            P::ConnectAccept(vec![1]),
            P::ConnectReject(ConnectReject::default()),
            P::OpaqueKe2(vec![1]),
            P::DeviceAuth2(vec![1]),
            P::SessionEstablished(SessionEstablished {}),
        ] {
            assert_eq!(
                check_peer_out(&mut env(body)),
                Err(ErrorCode::UnexpectedMessage)
            );
        }
        let mut no_body = env(P::OpaqueKe1(vec![1]));
        no_body.body = None;
        assert_eq!(
            check_peer_out(&mut no_body),
            Err(ErrorCode::MalformedMessage)
        );
        let mut short_id = env(P::OpaqueKe1(vec![1]));
        short_id.session_id = vec![1; 15];
        assert_eq!(
            check_peer_out(&mut short_id),
            Err(ErrorCode::MalformedMessage)
        );
        // Envelope: session ID 18 bytes, to_device_id 13, field 20's key 2
        // and length 3; `SignalMessage` adds key 1 and length 3. So a
        // payload of MAX - 40 makes exactly 64 KiB.
        let max = rapport_protocol::MAX_MESSAGE_BYTES;
        let mut fits = env(P::OpaqueKe1(vec![0; max - 40]));
        assert_eq!(check_peer_out(&mut fits), Ok(()));
        // One byte more fits the IPC frame but not a signaling message.
        let mut big = env(P::OpaqueKe1(vec![0; max - 39]));
        assert_eq!(check_peer_out(&mut big), Err(ErrorCode::MalformedMessage));
    }

    #[test]
    fn error_reply_carries_the_request_id() {
        let m = error_reply(9, ErrorCode::SessionUnknown, "no such session");
        assert_eq!(m.request_id, 9);
        let Some(Body::Error(e)) = m.body else {
            panic!("not an error")
        };
        assert_eq!(e.code(), ErrorCode::SessionUnknown);
    }
}
