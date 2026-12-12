//! Rapport wire protocol: Rust types generated from `proto/` plus helpers
//! defined in `docs/protocol.md` (device IDs, version constants).
#![forbid(unsafe_code)]

pub mod audit;
pub mod channel;
pub mod device_id;
pub mod invite;
mod redacted;

pub use channel::Channel;

/// Generated Protobuf types, package `rapport.v1`.
#[allow(clippy::all, clippy::pedantic, missing_docs)]
pub mod v1 {
    include!(concat!(env!("OUT_DIR"), "/rapport.v1.rs"));
}

/// Protocol major version; incompatible changes bump it (`docs/protocol.md` §5.1).
pub const PROTOCOL_MAJOR: u32 = 1;
/// Protocol minor version; backward-compatible additions bump it.
pub const PROTOCOL_MINOR: u32 = 0;

/// Upper bound for one signaling frame or data-channel message (§3.1, §3.2).
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;

#[cfg(test)]
mod tests {
    use super::v1::*;
    use prost::Message;

    #[test]
    fn signal_message_round_trip() {
        let msg = SignalMessage {
            body: Some(signal_message::Body::Login(Login {
                device_id: "12345678903".into(),
                device_pk: vec![7; 32],
                signature: vec![9; 64],
            })),
        };
        let bytes = msg.encode_to_vec();
        assert!(bytes.len() < super::MAX_MESSAGE_BYTES);
        assert_eq!(SignalMessage::decode(bytes.as_slice()).unwrap(), msg);
    }

    #[test]
    fn peer_envelope_with_piggybacked_sealed() {
        let env = PeerEnvelope {
            session_id: vec![1; 16],
            from_device_id: String::new(),
            to_device_id: "12345678903".into(),
            body: Some(peer_envelope::Body::OpaqueKe3(vec![3; 64])),
            piggyback_sealed: vec![
                Sealed {
                    seq: 0,
                    ciphertext: vec![0xaa; 80],
                },
                Sealed {
                    seq: 1,
                    ciphertext: vec![0xbb; 400],
                },
            ],
            peer_context: None,
        };
        let back = PeerEnvelope::decode(env.encode_to_vec().as_slice()).unwrap();
        assert_eq!(back, env);
    }

    #[test]
    fn connect_request_travels_as_original_bytes() {
        // A newer sender may add fields this build does not know. Simulate one
        // by appending field 99 (varint 1) to the serialized ConnectRequest.
        let mut raw = ConnectRequest {
            target_device_id: "12345678903".into(),
            controller_pk: vec![2; 32],
            ..Default::default()
        }
        .encode_to_vec();
        raw.extend_from_slice(&[0x98, 0x06, 0x01]);

        let env = PeerEnvelope {
            session_id: vec![1; 16],
            to_device_id: "12345678903".into(),
            body: Some(peer_envelope::Body::ConnectRequest(raw.clone())),
            ..Default::default()
        };
        let wire = env.encode_to_vec();

        // Relaying the envelope keeps the inner bytes exactly (transcript, §7.1).
        let back = PeerEnvelope::decode(wire.as_slice()).expect("decodes");
        assert_eq!(
            back.body,
            Some(peer_envelope::Body::ConnectRequest(raw.clone()))
        );

        // The bytes still decode as a ConnectRequest.
        let req = ConnectRequest::decode(raw.as_slice()).expect("decodes");
        assert_eq!(req.target_device_id, "12345678903");

        // Wire-compatible with the former nested-message field: field 10,
        // wire type 2, length, message bytes.
        let mut nested = vec![0x0a, 16];
        nested.extend_from_slice(&[1; 16]);
        nested.extend_from_slice(&[0x52, raw.len() as u8]);
        nested.extend_from_slice(&raw);
        let old = PeerEnvelope::decode(nested.as_slice()).expect("decodes");
        assert_eq!(old.body, Some(peer_envelope::Body::ConnectRequest(raw)));
    }

    #[test]
    fn input_message_round_trip() {
        let msg = InputMessage {
            body: Some(input_message::Body::Key(KeyEvent {
                hid_usage: 0x04, // 'A'
                down: true,
                lock_state: Some(LockState {
                    caps: false,
                    num: true,
                    scroll: false,
                }),
            })),
        };
        assert_eq!(
            InputMessage::decode(msg.encode_to_vec().as_slice()).unwrap(),
            msg
        );
    }

    #[test]
    fn unknown_fields_are_tolerated() {
        // A newer peer may add fields; older code must still decode (§3.4).
        let mut bytes = Heartbeat {}.encode_to_vec();
        bytes.extend_from_slice(&[0xc8, 0x3e, 0x01]); // field 1001, varint 1
        assert!(Heartbeat::decode(bytes.as_slice()).is_ok());
    }

    #[test]
    fn error_code_values_are_stable() {
        assert_eq!(ErrorCode::AuthFailed as i32, 40);
        assert_eq!(ErrorCode::FingerprintMismatch as i32, 51);
        assert_eq!(ErrorCode::EndedByLocalUser as i32, 63);
        assert_eq!(ErrorCode::InviteRequired as i32, 27);
        assert_eq!(ErrorCode::InviteInvalid as i32, 28);
        assert_eq!(ErrorCode::InUseByOther as i32, 37);
        assert_eq!(ErrorCode::TakenOver as i32, 64);
    }

    #[test]
    fn notice_kind_values_are_stable() {
        assert_eq!(NoticeKind::PeerDisplayChanged as i32, 5);
        assert_eq!(NoticeKind::ControlTakenOver as i32, 6);
        assert_eq!(NoticeKind::LocalInputActive as i32, 7);
        assert_eq!(NoticeKind::InputHeldByOther as i32, 8);
    }
}
