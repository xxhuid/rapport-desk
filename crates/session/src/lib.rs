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
pub mod path;
pub mod recovery;

pub use agent::{AgentAction, AgentSession};
pub use controller::{ControllerEvent, ControllerSession};

use prost::Message;
use rapport_protocol::{Channel, MAX_MESSAGE_BYTES};
use std::time::{Duration, Instant};
use thiserror::Error;

/// Session heartbeat interval (`docs/protocol.md` §8.2).
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
/// No control message for this long means the session path is broken.
pub const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(3);
/// Controller: no answer to its own pings for this long means the agent
/// does not hear it, even if the agent is still heard (recovery design
/// §12.5).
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

/// Tracks liveness of the peer on the `control` channel.
///
/// Time is passed in explicitly so the logic is testable without sleeping.
#[derive(Debug)]
pub struct HeartbeatMonitor {
    last_seen: Instant,
    timeout: Duration,
    /// Silence is no sign of a break until then.
    grace_until: Option<Instant>,
}

impl HeartbeatMonitor {
    pub fn new(now: Instant) -> Self {
        Self::with_timeout(now, HEARTBEAT_TIMEOUT)
    }

    pub fn with_timeout(now: Instant, timeout: Duration) -> Self {
        Self {
            last_seen: now,
            timeout,
            grace_until: None,
        }
    }

    /// Call on every message received on the `control` channel.
    pub fn on_message(&mut self, now: Instant) {
        self.grace_until = None;
        if now > self.last_seen {
            self.last_seen = now;
        }
    }

    /// The path is known to be back, but `control` may stay blocked for a
    /// while (recovery design §12.12): until the next message, at most
    /// `limit`, silence is accepted.
    pub fn grace(&mut self, now: Instant, limit: Duration) {
        self.grace_until = Some(now + limit);
    }

    pub fn end_grace(&mut self) {
        self.grace_until = None;
    }

    pub fn is_alive(&self, now: Instant) -> bool {
        self.grace_until.is_some_and(|t| now < t)
            || now.saturating_duration_since(self.last_seen) < self.timeout
    }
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
    fn heartbeat_alive_until_timeout() {
        let t0 = Instant::now();
        let mut m = HeartbeatMonitor::new(t0);
        assert!(m.is_alive(t0 + Duration::from_millis(2999)));
        assert!(!m.is_alive(t0 + HEARTBEAT_TIMEOUT));
        m.on_message(t0 + Duration::from_secs(2));
        assert!(m.is_alive(t0 + Duration::from_millis(4999)));
        assert!(!m.is_alive(t0 + Duration::from_secs(5)));
    }

    #[test]
    fn grace_lasts_until_the_next_message_or_its_limit() {
        let t0 = Instant::now();
        let s = Duration::from_secs;
        let mut m = HeartbeatMonitor::new(t0);
        m.grace(t0 + s(10), s(16));
        assert!(m.is_alive(t0 + s(25)));
        assert!(!m.is_alive(t0 + s(26)));
        // A message ends it: the usual limit counts again.
        m.on_message(t0 + s(12));
        assert!(m.is_alive(t0 + s(14)));
        assert!(!m.is_alive(t0 + s(15)));
        m.grace(t0 + s(15), s(16));
        m.end_grace();
        assert!(!m.is_alive(t0 + s(15)));
    }

    #[test]
    fn heartbeat_older_timestamps_do_not_rewind() {
        let t0 = Instant::now();
        let mut m = HeartbeatMonitor::new(t0 + Duration::from_secs(2));
        m.on_message(t0);
        assert!(m.is_alive(t0 + Duration::from_millis(4999)));
    }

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
