//! WebRTC transport for Rapport (ADR 0001: webrtc-rs). Upper layers see only
//! "one video track plus data channels by label"; this is the only crate
//! allowed to depend on `webrtc` / `rtc` directly (AGENTS.md §3).
//!
//! Roles follow `docs/protocol.md` §6: the controller (C) creates the offer
//! and receives video; the agent (A) answers and sends video. SDP and ICE
//! candidates are opaque strings here; the session layer seals them
//! (`docs/protocol.md` §7.3) before they cross the signaling server.
#![forbid(unsafe_code)]

mod keyframe;
mod peer;

pub use peer::Peer;

use thiserror::Error;

/// Data channel labels and reliability (`docs/protocol.md` §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Channel {
    Control,
    Input,
    Cursor,
    Clipboard,
    File,
}

impl Channel {
    pub const ALL: [Channel; 5] = [
        Channel::Control,
        Channel::Input,
        Channel::Cursor,
        Channel::Clipboard,
        Channel::File,
    ];

    /// Label used when creating the data channel.
    pub fn label(self) -> &'static str {
        match self {
            Channel::Control => "control",
            Channel::Input => "input",
            Channel::Cursor => "cursor",
            Channel::Clipboard => "clipboard",
            Channel::File => "file",
        }
    }

    /// Reliable and ordered, except the cursor channel (latest value wins).
    pub fn reliable(self) -> bool {
        !matches!(self, Channel::Cursor)
    }

    pub fn from_label(label: &str) -> Option<Channel> {
        Channel::ALL.into_iter().find(|c| c.label() == label)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Creates the offer and the data channels, receives video.
    Controller,
    /// Answers, sends video.
    Agent,
}

/// A STUN/TURN server (`docs/protocol.md` §6.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IceServer {
    pub urls: Vec<String>,
    pub username: String,
    pub credential: String,
}

#[derive(Debug, Clone)]
pub struct TransportConfig {
    pub role: Role,
    pub ice_servers: Vec<IceServer>,
    /// Local UDP sockets to gather host candidates on, e.g. `0.0.0.0:0`.
    pub udp_addrs: Vec<String>,
    /// Bandwidth estimator range for the video sender (agent only).
    pub initial_bitrate_bps: u64,
    pub min_bitrate_bps: u64,
    pub max_bitrate_bps: u64,
}

impl TransportConfig {
    pub fn new(role: Role) -> Self {
        Self {
            role,
            ice_servers: Vec::new(),
            udp_addrs: vec!["0.0.0.0:0".into()],
            initial_bitrate_bps: 1_000_000,
            min_bitrate_bps: 300_000,
            max_bitrate_bps: 20_000_000,
        }
    }
}

/// A trickle ICE candidate, as exchanged through sealed signaling messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IceCandidate {
    pub candidate: String,
    pub sdp_mid: Option<String>,
    pub sdp_mline_index: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A local candidate to send to the peer (trickle ICE).
    LocalCandidate(IceCandidate),
    /// Local candidate gathering finished.
    GatheringComplete,
    Connected,
    /// The path broke; ICE restart may recover it (`docs/protocol.md` §9.1).
    Disconnected,
    Failed,
    Closed,
    ChannelOpen(Channel),
    Data {
        channel: Channel,
        data: Vec<u8>,
    },
    /// A complete H.264 access unit (Annex-B), controller only.
    VideoFrame {
        data: Vec<u8>,
        rtp_timestamp: u32,
    },
    /// Video packets were lost; the controller already asked for a keyframe.
    VideoLoss,
    /// The receiver asked for a keyframe (PLI/FIR), agent only.
    KeyframeRequested,
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("webrtc: {0}")]
    WebRtc(String),
    #[error("SDP has no sha-256 DTLS fingerprint")]
    NoFingerprint,
    #[error("remote DTLS certificate does not match the expected fingerprint")]
    FingerprintMismatch,
    #[error("channel {0:?} is not open")]
    ChannelNotOpen(Channel),
    #[error("this operation needs role {0:?}")]
    WrongRole(Role),
}

impl From<webrtc::error::Error> for TransportError {
    fn from(e: webrtc::error::Error) -> Self {
        TransportError::WebRtc(e.to_string())
    }
}

/// Extracts the sha-256 DTLS fingerprint from an SDP (`a=fingerprint:`).
pub fn sdp_fingerprint(sdp: &str) -> Result<[u8; 32], TransportError> {
    let line = sdp
        .lines()
        .find_map(|l| l.trim().strip_prefix("a=fingerprint:sha-256 "))
        .ok_or(TransportError::NoFingerprint)?;
    let bytes: Vec<u8> = line
        .trim()
        .split(':')
        .map(|h| u8::from_str_radix(h, 16))
        .collect::<Result<_, _>>()
        .map_err(|_| TransportError::NoFingerprint)?;
    bytes.try_into().map_err(|_| TransportError::NoFingerprint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_round_trip() {
        for c in Channel::ALL {
            assert_eq!(Channel::from_label(c.label()), Some(c));
        }
        assert_eq!(Channel::from_label("unknown"), None);
    }

    #[test]
    fn only_cursor_is_unreliable() {
        assert!(!Channel::Cursor.reliable());
        assert!(Channel::Control.reliable() && Channel::Input.reliable());
    }

    #[test]
    fn parses_sdp_fingerprint() {
        let hex: Vec<String> = (0..32u8).map(|b| format!("{b:02X}")).collect();
        let sdp = format!("v=0\r\na=fingerprint:sha-256 {}\r\n", hex.join(":"));
        let fp = sdp_fingerprint(&sdp).unwrap();
        assert_eq!(fp[0], 0);
        assert_eq!(fp[31], 31);
        assert!(matches!(
            sdp_fingerprint("v=0\r\n"),
            Err(TransportError::NoFingerprint)
        ));
        assert!(matches!(
            sdp_fingerprint("a=fingerprint:sha-256 AA:BB\r\n"),
            Err(TransportError::NoFingerprint)
        ));
    }
}
