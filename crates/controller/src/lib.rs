//! The controller (C) side of a connection, without platform code
//! (`docs/stage2-client-design.md` §3–§6).
//!
//! * [`secret`]: the password and second-factor code, wiped after use and
//!   never printed;
//! * [`key`]: the controller key, one per OS user;
//! * [`address_book`]: known devices and their pinned agent keys;
//! * [`link`]: [`AgentLink`], the one IPC connection to the agent on this
//!   computer, shared by every session;
//! * [`connect`]: one connection attempt, from `OpenLocalSession` to a
//!   WebRTC connection whose DTLS fingerprint checked out;
//! * [`error`]: why an attempt failed, as codes the UI localizes.
//!
//! The desktop client (`apps/client`) drives this crate; the agent's end
//! to end tests use it as the real controller.
#![deny(unsafe_code)]

pub mod address_book;
pub mod connect;
pub mod error;
pub mod key;
pub mod link;
pub mod secret;

pub use address_book::{AddressBook, BookStore, Entry};
pub use connect::{ConnectOptions, ConnectParams, Connection, Stage, connect};
pub use error::ConnectError;
pub use link::{AgentLink, Inbound, LocalSession};
pub use secret::{Password, SecondFactorCode};
