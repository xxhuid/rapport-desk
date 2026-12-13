//! Session management (`docs/stage2-agent-design.md` §6): the session
//! table, one task per incoming session, control ownership and input
//! arbitration.

pub mod arbiter;
pub mod hooks;
pub mod host;
pub mod incoming;
pub mod limits;
pub mod manager;
pub mod policy;
pub mod trust;
