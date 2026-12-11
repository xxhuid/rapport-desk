//! Rapport signaling server (`docs/protocol.md` §3.1, §4, §6.5;
//! `docs/security.md` §6.1).
//!
//! It never sees passwords, screens, keys or session content: it forwards
//! PAKE messages and sealed ciphertext between devices, and only reads which
//! kind of message each envelope carries.
#![forbid(unsafe_code)]

pub mod admin;
pub mod auth_gate;
pub mod config;
pub mod conn;
pub mod hub;
pub mod ids;
pub mod invite;
pub mod limits;
pub mod net;
pub mod server;
pub mod store;
pub mod turn;
