//! Rapport wire protocol: Rust types generated from `proto/` plus helpers
//! defined in `docs/protocol.md` (device IDs, version constants).
#![forbid(unsafe_code)]

pub mod channel;
pub mod device_id;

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
    }
}
