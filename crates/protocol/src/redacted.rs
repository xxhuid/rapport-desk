//! `Debug` for the IPC messages that carry secrets (passwords, the TOTP
//! secret, recovery codes, invite codes; `docs/stage2-unattended-design.md`
//! §3). prost's derived `Debug` is turned off for them in `build.rs`; these
//! print only what is safe to log.

use std::fmt;

use crate::v1::{
    RecoveryCodes, RegenerateRecoveryCodes, SetInviteCode, SetPassword, TotpBegin, TotpConfirm,
    TotpDisable, TotpPending,
};

const R: &str = "[REDACTED]";

impl fmt::Debug for SetPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetPassword")
            .field("current_password", &R)
            .field("new_password", &R)
            .finish()
    }
}

impl fmt::Debug for TotpBegin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpBegin")
            .field("current_password", &R)
            .finish()
    }
}

impl fmt::Debug for TotpPending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpPending")
            .field("pending_id", &R)
            .field("otpauth_uri", &R)
            .field("expires_at_s", &self.expires_at_s)
            .finish()
    }
}

impl fmt::Debug for TotpConfirm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpConfirm")
            .field("pending_id", &R)
            .field("code", &R)
            .finish()
    }
}

impl fmt::Debug for RecoveryCodes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryCodes")
            .field("count", &self.codes.len())
            .finish()
    }
}

impl fmt::Debug for TotpDisable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpDisable")
            .field("current_password", &R)
            .finish()
    }
}

impl fmt::Debug for RegenerateRecoveryCodes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegenerateRecoveryCodes")
            .field("current_password", &R)
            .finish()
    }
}

impl fmt::Debug for SetInviteCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetInviteCode")
            .field("invite_code", &R)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use crate::v1::{IpcMessage, ipc_message::Body};

    use super::*;

    #[test]
    fn secrets_never_show_in_debug() {
        let secret = "hunter2-correct-horse";
        let bodies = [
            Body::SetPassword(SetPassword {
                current_password: secret.into(),
                new_password: secret.into(),
            }),
            Body::TotpBegin(TotpBegin {
                current_password: secret.into(),
            }),
            Body::TotpPending(TotpPending {
                pending_id: secret.as_bytes().to_vec(),
                otpauth_uri: secret.into(),
                expires_at_s: 1,
            }),
            Body::TotpConfirm(TotpConfirm {
                pending_id: secret.as_bytes().to_vec(),
                code: secret.into(),
            }),
            Body::RecoveryCodes(RecoveryCodes {
                codes: vec![secret.into()],
            }),
            Body::TotpDisable(TotpDisable {
                current_password: secret.into(),
            }),
            Body::RegenerateRecoveryCodes(RegenerateRecoveryCodes {
                current_password: secret.into(),
            }),
            Body::SetInviteCode(SetInviteCode {
                invite_code: secret.into(),
            }),
        ];
        for body in bodies {
            let msg = IpcMessage {
                request_id: 1,
                body: Some(body),
            };
            let text = format!("{msg:?} {msg:#?}");
            assert!(!text.contains(secret), "{text}");
            // Also not as bytes (pending IDs are `Vec<u8>`).
            assert!(!text.contains("104, 117, 110"), "{text}");
            assert!(text.contains("REDACTED") || text.contains("count"));
        }
    }
}
