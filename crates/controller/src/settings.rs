//! This computer's unattended settings, through the local agent
//! (`docs/stage2-unattended-design.md` §2.3, §5): the long-term password,
//! the verification code (TOTP) and its recovery codes, the invite code.
//!
//! The agent decides everything (password rules, the current password, the
//! settings lockout); this side only carries the request and turns refusals
//! into codes the UI localizes. Secrets (passwords, the `otpauth://` URI,
//! recovery codes) are wiped once sent or once the caller drops them.

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use rapport_ipc::IpcError;
use rapport_protocol::v1::{
    AuthSettings, ErrorCode, GetAuthSettings, RegenerateRecoveryCodes, SetInviteCode, SetPassword,
    TotpBegin, TotpCancel, TotpConfirm, TotpDisable, ipc_message::Body,
};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::link::AgentLink;
use crate::secret::Password;

/// Saving a password builds an OPAQUE record and checks the current
/// password in-process (two Argon2id runs of 64 MiB); debug builds are far
/// slower than release, so the agent gets more than the usual 10 s.
pub const SLOW_REPLY: Duration = Duration::from_secs(60);
/// Every other settings request.
pub const REPLY: Duration = Duration::from_secs(10);

/// Why the agent refused a settings request: its code and arguments
/// (`rule`, `warning`, `suggestions`, `attempts_left`, `retry_after_s`),
/// which hold codes and numbers only, never the secret itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: ErrorCode,
    pub args: HashMap<String, String>,
}

impl Refusal {
    pub fn arg(&self, name: &str) -> Option<&str> {
        self.args.get(name).map(String::as_str)
    }

    pub fn arg_u32(&self, name: &str) -> Option<u32> {
        self.arg(name)?.parse().ok()
    }
}

#[derive(Debug, Error)]
pub enum SettingsError {
    #[error("refused: {0:?}")]
    Refused(Refusal),
    #[error("local agent: {0}")]
    Ipc(#[from] IpcError),
    #[error("unexpected reply from the agent")]
    Unexpected,
}

fn refused(code: ErrorCode) -> SettingsError {
    SettingsError::Refused(Refusal {
        code,
        args: HashMap::new(),
    })
}

/// A started TOTP setup: shown as a QR code until confirmed or cancelled.
pub struct TotpSetup {
    pub pending_id: [u8; 16],
    /// `otpauth://totp/...`: the TOTP secret itself.
    pub uri: Zeroizing<String>,
    pub expires_at_s: u64,
}

impl fmt::Debug for TotpSetup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpSetup")
            .field("expires_at_s", &self.expires_at_s)
            .finish_non_exhaustive()
    }
}

/// Recovery codes, shown once.
pub struct RecoveryCodeList(pub Vec<Zeroizing<String>>);

impl fmt::Debug for RecoveryCodeList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RecoveryCodeList({} codes, [REDACTED])", self.0.len())
    }
}

/// The password as the proto field wants it; wiped by `wipe_secrets` once
/// the request is written.
fn field(p: &Password) -> String {
    p.as_str().to_owned()
}

impl AgentLink {
    async fn settings_call(&self, body: Body, timeout: Duration) -> Result<Body, SettingsError> {
        match self.client().call(body, timeout).await? {
            Body::Error(e) => Err(SettingsError::Refused(Refusal {
                code: match e.code() {
                    ErrorCode::Unspecified => ErrorCode::Internal,
                    c => c,
                },
                args: e.args,
            })),
            other => Ok(other),
        }
    }

    async fn expect_ok(&self, body: Body, timeout: Duration) -> Result<(), SettingsError> {
        match self.settings_call(body, timeout).await? {
            Body::Ok(_) => Ok(()),
            mut other => {
                wipe(&mut other);
                Err(SettingsError::Unexpected)
            }
        }
    }

    /// The current settings (also pushed on [`AgentLink::auth_settings_events`]
    /// while status is watched).
    pub async fn auth_settings(&self) -> Result<AuthSettings, SettingsError> {
        match self
            .settings_call(Body::GetAuthSettings(GetAuthSettings {}), REPLY)
            .await?
        {
            Body::AuthSettings(s) => {
                self.set_auth_settings(s);
                Ok(s)
            }
            mut other => {
                wipe(&mut other);
                Err(SettingsError::Unexpected)
            }
        }
    }

    /// Sets the password. `current` is needed once one is set, except on an
    /// elevated connection (forgotten password, design §2.4).
    pub async fn set_password(
        &self,
        current: Option<&Password>,
        new: &Password,
    ) -> Result<(), SettingsError> {
        if new.is_empty() {
            return Err(refused(ErrorCode::PasswordRejected));
        }
        let req = Body::SetPassword(SetPassword {
            current_password: current.map(field).unwrap_or_default(),
            new_password: field(new),
        });
        self.expect_ok(req, SLOW_REPLY).await
    }

    /// Starts a TOTP setup: nothing changes until [`Self::totp_confirm`].
    pub async fn totp_begin(&self, current: &Password) -> Result<TotpSetup, SettingsError> {
        let req = Body::TotpBegin(TotpBegin {
            current_password: field(current),
        });
        match self.settings_call(req, SLOW_REPLY).await? {
            Body::TotpPending(mut p) => {
                let uri = Zeroizing::new(std::mem::take(&mut p.otpauth_uri));
                let pending_id: [u8; 16] = p
                    .pending_id
                    .as_slice()
                    .try_into()
                    .map_err(|_| SettingsError::Unexpected)?;
                Ok(TotpSetup {
                    pending_id,
                    uri,
                    expires_at_s: p.expires_at_s,
                })
            }
            mut other => {
                wipe(&mut other);
                Err(SettingsError::Unexpected)
            }
        }
    }

    /// Turns the verification code on once `code` (6 digits from the
    /// authenticator) matches; returns the new recovery codes.
    pub async fn totp_confirm(
        &self,
        pending_id: &[u8; 16],
        code: &str,
    ) -> Result<RecoveryCodeList, SettingsError> {
        let req = Body::TotpConfirm(TotpConfirm {
            pending_id: pending_id.to_vec(),
            code: code.to_owned(),
        });
        self.codes(req).await
    }

    pub async fn totp_cancel(&self, pending_id: &[u8; 16]) -> Result<(), SettingsError> {
        let req = Body::TotpCancel(TotpCancel {
            pending_id: pending_id.to_vec(),
        });
        self.expect_ok(req, REPLY).await
    }

    pub async fn totp_disable(&self, current: &Password) -> Result<(), SettingsError> {
        let req = Body::TotpDisable(TotpDisable {
            current_password: field(current),
        });
        self.expect_ok(req, SLOW_REPLY).await
    }

    /// New recovery codes; the old ones stop working at once.
    pub async fn regenerate_recovery_codes(
        &self,
        current: &Password,
    ) -> Result<RecoveryCodeList, SettingsError> {
        let req = Body::RegenerateRecoveryCodes(RegenerateRecoveryCodes {
            current_password: field(current),
        });
        self.codes(req).await
    }

    /// Hands an invite code to the agent for its first registration.
    pub async fn set_invite_code(&self, code: &str) -> Result<(), SettingsError> {
        let req = Body::SetInviteCode(SetInviteCode {
            invite_code: code.to_owned(),
        });
        self.expect_ok(req, REPLY).await
    }

    async fn codes(&self, req: Body) -> Result<RecoveryCodeList, SettingsError> {
        match self.settings_call(req, SLOW_REPLY).await? {
            Body::RecoveryCodes(mut r) => Ok(RecoveryCodeList(
                std::mem::take(&mut r.codes)
                    .into_iter()
                    .map(Zeroizing::new)
                    .collect(),
            )),
            mut other => {
                wipe(&mut other);
                Err(SettingsError::Unexpected)
            }
        }
    }
}

/// Wipes the secret fields of a reply nobody uses.
fn wipe(body: &mut Body) {
    match body {
        Body::TotpPending(p) => p.otpauth_uri.zeroize(),
        Body::RecoveryCodes(r) => r.codes.iter_mut().for_each(Zeroize::zeroize),
        _ => {}
    }
}

#[cfg(test)]
mod tests;
