//! The named pipe itself (design §2.2, §2.3): Windows only for now; other
//! platforms compile and return [`IpcError::Unsupported`].
//!
//! * [`PipeListener`] (agent): creates the pipe with its access list and
//!   tells who connected;
//! * [`connect`] (controller): opens the pipe and tells who serves it.
//!
//! Deciding whether that peer is acceptable is the caller's job, with a
//! [`crate::PeerCheck`].

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;
#[cfg(windows)]
pub use windows::*;

#[cfg(not(windows))]
mod other;
#[cfg(not(windows))]
pub use other::*;
