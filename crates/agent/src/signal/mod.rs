//! Connection to the signaling server (`docs/stage2-agent-design.md` §5).

pub mod backoff;
mod client;
pub mod url;

// Status types are consumed by the tray (task 2.4 step 5) and the tests.
#[allow(unused_imports)]
pub use client::{
    ClientConfig, DeviceIdStore, OfflineReason, SendError, SignalEvent, SignalHandle, Status,
    Timing, spawn,
};
