//! Session layer (`docs/protocol.md` §8, §9): what flows over the data
//! channels once a connection is up.
//!
//! Sans-I/O state machines: feed received bytes and the current time, get
//! back what to send and what to do. No sockets, threads or platform code,
//! so everything here is unit-tested on every CI platform.
#![forbid(unsafe_code)]

pub mod agent;
pub mod controller;
pub mod cursor;
#[cfg(feature = "dev-lan")]
pub mod dev_lan;
pub mod establish;
pub mod liveness;
pub mod log_limit;
pub mod path;
pub mod recovery;

pub use agent::{AgentAction, AgentSession};
pub use controller::{ControllerEvent, ControllerSession};
pub use liveness::Cause;

use prost::Message;
use rapport_protocol::{Channel, MAX_MESSAGE_BYTES};
use std::time::{Duration, Instant};
use thiserror::Error;

/// Session heartbeat interval (`docs/protocol.md` §8.2).
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
/// Nothing at all from the other side for this long means the session path
/// is broken (recovery design §13.3).
pub const DATA_TIMEOUT: Duration = Duration::from_secs(3);
/// Agent: no message for this long releases every key, even if the path
/// still works (recovery design §13.3). Controller: no answer to its own
/// pings for this long holds the user's input back (§13.12).
pub const RELEASE_TIMEOUT: Duration = Duration::from_secs(3);
/// Controller: no answer to its own pings nor to ICE's checks for this long
/// means the agent does not hear it, even if the agent is still heard
/// (recovery design §12.5, §13.3).
pub const PONG_TIMEOUT: Duration = Duration::from_secs(6);
/// `SessionHello.features`: the controller sends `ReleaseAll` on `input`
/// first after a recovery with an ICE restart, so that the agent can tell
/// input from before the break (recovery design §12.13).
pub const FEATURE_INPUT_RESYNC: &str = "input.resync";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SessionError {
    #[error("message of {0} bytes exceeds the {MAX_MESSAGE_BYTES}-byte limit")]
    TooLarge(usize),
    #[error("malformed message: {0}")]
    Malformed(String),
    #[error("message arrived before the session handshake")]
    NotStarted,
}

/// Bytes to put on a data channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    pub channel: Channel,
    pub data: Vec<u8>,
}

impl Outgoing {
    pub fn new(channel: Channel, msg: &impl Message) -> Self {
        Self {
            channel,
            data: msg.encode_to_vec(),
        }
    }
}

/// Validates the size, then decodes. Every message from the network goes
/// through here (AGENTS.md: check length and format before processing).
pub fn decode<M: Message + Default>(bytes: &[u8]) -> Result<M, SessionError> {
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(SessionError::TooLarge(bytes.len()));
    }
    M::decode(bytes).map_err(|e| SessionError::Malformed(e.to_string()))
}

/// Sends a ping every [`HEARTBEAT_INTERVAL`] and measures round-trip time.
#[derive(Debug)]
pub(crate) struct Pinger {
    epoch: Instant,
    next: Instant,
    seq: u64,
    pub rtt: Option<Duration>,
}

impl Pinger {
    pub fn new(now: Instant) -> Self {
        Self {
            epoch: now,
            next: now,
            seq: 0,
            rtt: None,
        }
    }

    fn ms(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.epoch).as_millis()).unwrap_or(u64::MAX)
    }

    /// Returns a ping to send if one is due.
    pub fn due(&mut self, now: Instant) -> Option<rapport_protocol::v1::Ping> {
        if now < self.next {
            return None;
        }
        self.next = now + HEARTBEAT_INTERVAL;
        self.seq += 1;
        Some(rapport_protocol::v1::Ping {
            seq: self.seq,
            sent_at_ms: self.ms(now),
        })
    }

    /// False if it answers no ping of ours.
    pub fn on_pong(&mut self, now: Instant, pong: &rapport_protocol::v1::Pong) -> bool {
        let sent = pong.echo_sent_at_ms;
        let now_ms = self.ms(now);
        let ours = pong.seq <= self.seq && sent <= now_ms;
        if ours {
            self.rtt = Some(Duration::from_millis(now_ms - sent));
        }
        ours
    }

    /// Makes a ping due now and returns its `seq`.
    pub fn hurry(&mut self, now: Instant) -> u64 {
        self.next = now;
        self.seq + 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rapport_protocol::v1::{ControlMessage, Pong};

    #[test]
    fn decode_rejects_oversized_and_garbage() {
        let big = vec![0u8; MAX_MESSAGE_BYTES + 1];
        assert_eq!(
            decode::<ControlMessage>(&big),
            Err(SessionError::TooLarge(MAX_MESSAGE_BYTES + 1))
        );
        assert!(matches!(
            decode::<ControlMessage>(&[0xFF, 0xFF, 0xFF]),
            Err(SessionError::Malformed(_))
        ));
    }

    #[test]
    fn pinger_paces_and_measures_rtt() {
        let t0 = Instant::now();
        let mut p = Pinger::new(t0);
        let ping = p.due(t0).unwrap();
        assert!(p.due(t0 + Duration::from_millis(500)).is_none());
        p.on_pong(
            t0 + Duration::from_millis(40),
            &Pong {
                seq: ping.seq,
                echo_sent_at_ms: ping.sent_at_ms,
            },
        );
        assert_eq!(p.rtt, Some(Duration::from_millis(40)));
        assert!(p.due(t0 + HEARTBEAT_INTERVAL).is_some());
        // A forged pong from the future is ignored.
        p.on_pong(
            t0 + Duration::from_secs(2),
            &Pong {
                seq: 99,
                echo_sent_at_ms: 0,
            },
        );
        assert_eq!(p.rtt, Some(Duration::from_millis(40)));
    }
}
