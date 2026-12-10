//! Local IPC between `rapport-client` and `rapport-agent` on one computer
//! (`docs/stage2-ipc-design.md`).
//!
//! * [`frame`]: length-prefixed `IpcMessage` frames with a size limit;
//! * [`message`]: which side may send what, `peer_out` checks, tiers;
//! * [`peer`]: who is on the other end of the pipe, and whether that is
//!   the program we expect;
//! * [`pipe`]: the Windows named pipe (other platforms: `Unsupported`);
//! * [`client`]: [`IpcClient`], the controller's side of the connection.
//!
//! The agent's side of the connection lives in `rapport-agent`.
#![deny(unsafe_code)]

pub mod client;
mod error;
pub mod frame;
pub mod message;
pub mod name;
pub mod peer;
pub mod pipe;

pub use client::IpcClient;
pub use error::IpcError;
pub use peer::{ExpectedPeer, PeerCheck, PeerInfo};

/// Version carried in `IpcHello` / `IpcWelcome`. Both programs ship
/// together, so the agent accepts only its own version.
pub const IPC_VERSION: u32 = 1;

/// Largest frame body: a signaling message (64 KiB) plus room for the
/// `IpcMessage` field header around a forwarded envelope (design §4.1).
pub const MAX_FRAME_BYTES: usize = rapport_protocol::MAX_MESSAGE_BYTES + 256;

/// Pipe instances (design §6.2). One always stays free and listening, so
/// `MAX_CONNECTIONS - 1` clients can be connected at once.
pub const MAX_CONNECTIONS: usize = 8;
