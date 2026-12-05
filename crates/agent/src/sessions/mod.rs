//! Session management (`docs/stage2-agent-design.md` §6). Step 3 adds the
//! pure-logic parts: control ownership and input arbitration. The session
//! table and the handshake wiring follow in step 4.

pub mod arbiter;
pub mod policy;
