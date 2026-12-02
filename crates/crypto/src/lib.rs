//! Cryptographic building blocks for Rapport: PAKE (OPAQUE, SPAKE2), device
//! signatures, the transcript hash, key schedule and sealed peer messages.
//!
//! Stage 0 only fixes the domain-separation labels from `docs/protocol.md`
//! so that every later component uses the same strings. Implementations land
//! in stage 2 and must be reviewed in a separate session (AGENTS.md §6.8).
#![forbid(unsafe_code)]

/// Domain-separation labels (`docs/protocol.md` §4.2, §6.3, §7).
pub mod labels {
    pub const REGISTER: &[u8] = b"rapport/v1/register";
    pub const LOGIN: &[u8] = b"rapport/v1/login";
    pub const TRANSCRIPT: &[u8] = b"rapport/v1/transcript";
    pub const DEVICE_AUTH_AGENT: &[u8] = b"rapport/v1/device-auth/A";
    pub const DEVICE_AUTH_CONTROLLER: &[u8] = b"rapport/v1/device-auth/C";
    pub const CONTROLLER_POP: &[u8] = b"rapport/v1/controller-pop";
    pub const SEAL_C2A: &[u8] = b"rapport/v1/seal c2a";
    pub const SEAL_A2C: &[u8] = b"rapport/v1/seal a2c";
    pub const CONFIRM_C: &[u8] = b"rapport/v1/confirm c";
    pub const CONFIRM_A: &[u8] = b"rapport/v1/confirm a";
    pub const CONFIRM: &[u8] = b"rapport/v1/confirm";
    pub const EXPORTER: &[u8] = b"rapport/v1/exporter";
    pub const SEALED_AAD: &[u8] = b"rapport/v1/sealed";
}

#[cfg(test)]
mod tests {
    use super::labels::*;

    #[test]
    fn labels_are_unique_and_versioned() {
        let all = [
            REGISTER,
            LOGIN,
            TRANSCRIPT,
            DEVICE_AUTH_AGENT,
            DEVICE_AUTH_CONTROLLER,
            CONTROLLER_POP,
            SEAL_C2A,
            SEAL_A2C,
            CONFIRM_C,
            CONFIRM_A,
            CONFIRM,
            EXPORTER,
            SEALED_AAD,
        ];
        for (i, a) in all.iter().enumerate() {
            assert!(a.starts_with(b"rapport/v1/"));
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }
}
