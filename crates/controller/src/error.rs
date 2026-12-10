//! Why a connection attempt failed (`docs/stage2-client-design.md` §6.8).
//!
//! Each variant has a kebab-case [`ConnectError::reason`] the UI localizes
//! (`end-reason-<code>`); nothing here is user-visible text. Details never
//! contain the password, the code, SDPs or keys beyond public fingerprints.

use rapport_ipc::IpcError;
use rapport_protocol::v1::ErrorCode;
use thiserror::Error;

/// Who sent a refusal: the agent (`ConnectReject`, `Hangup`) or the
/// signaling server (`Error`), which must not be able to claim agent-only
/// outcomes such as a login lockout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    Agent,
    Server,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConnectError {
    // -- this computer ------------------------------------------------------
    #[error("the local agent is not running")]
    AgentNotRunning,
    /// The pipe is served by something other than our `rapport-agent`.
    #[error("the local agent failed its check: {0}")]
    AgentUntrusted(String),
    #[error("the connection to the local agent was lost")]
    AgentDisconnected,
    #[error("the local agent did not answer")]
    AgentNoReply,
    /// The agent is not connected to the signaling server (`SIGNAL_OFFLINE`).
    #[error("this computer is not connected to the server")]
    SignalOffline,
    /// The agent's limit of sessions or messages for local controllers.
    #[error("too many connections from this computer")]
    TooManySessions,
    /// The signaling server limits this device (`RATE_LIMITED` from the
    /// server, not a login lockout).
    #[error("the server is limiting this device")]
    ServerBusy { retry_after_s: Option<u32> },

    // -- the other computer -------------------------------------------------
    #[error("the other computer did not answer")]
    NoAnswer,
    #[error("the other computer is offline")]
    PeerOffline,
    #[error("the other computer has too many connections")]
    PeerBusy,
    /// Too many failed logins (`RATE_LIMITED`); `None`: not said for how long.
    #[error("locked after too many failed logins")]
    Locked { retry_after_s: Option<u32> },
    #[error("the other computer does not allow this one")]
    NotAllowed,
    /// `AUTH_METHOD_UNAVAILABLE`: in stage 2, the agent has no password set
    /// (unattended access is off).
    #[error("the other computer has no password set")]
    NoPassword,
    #[error("protocol versions differ")]
    VersionMismatch,
    /// OPAQUE failed here: the password is wrong. Only ever decided
    /// locally: a remote `AUTH_FAILED` before KE2 is not this (design §6.2).
    #[error("wrong password")]
    WrongPassword,
    /// The password was right (OPAQUE succeeded here) but the agent still
    /// refused: it wants a second factor and none was given.
    #[error("a verification code is needed")]
    SecondFactorNeeded,
    /// As above with a code given: wrong, used already, or the agent does
    /// not use codes at all (it refuses an unexpected one).
    #[error("the verification code was refused")]
    SecondFactorRejected,
    /// The agent key differs from the pinned one (protocol §2.4). Nothing
    /// was sent with the password. `old`/`new` are public keys, for their
    /// fingerprints.
    #[error("the other computer's identity changed")]
    IdentityChanged { old: [u8; 32], new: [u8; 32] },
    /// A DTLS fingerprint check failed (security rule 2).
    #[error("security check failed: {0}")]
    SecurityCheckFailed(&'static str),
    #[error("the other computer is being controlled from another device")]
    InUseByOther,
    #[error("the user at the other computer ended the connection")]
    EndedByRemoteUser,
    /// WebRTC did not connect in time, or failed.
    #[error("no connection could be established")]
    ConnectFailed,
    /// A code this build has no special case for.
    #[error("the other side refused: {0:?}")]
    Remote(ErrorCode),
    #[error("internal error: {0}")]
    Internal(String),
}

impl ConnectError {
    /// Code for the UI (`end-reason-<code>` in `client.ftl`).
    pub fn reason(&self) -> &'static str {
        match self {
            Self::AgentNotRunning => "agent-not-running",
            Self::AgentUntrusted(_) => "agent-untrusted",
            Self::AgentDisconnected => "agent-disconnected",
            Self::AgentNoReply => "agent-no-reply",
            Self::SignalOffline => "signal-offline",
            Self::TooManySessions => "too-many-sessions",
            Self::ServerBusy { .. } => "server-busy",
            Self::NoAnswer => "no-answer",
            Self::PeerOffline => "peer-offline",
            Self::PeerBusy => "peer-busy",
            Self::Locked { .. } => "locked",
            Self::NotAllowed => "not-allowed",
            Self::NoPassword => "no-password",
            Self::VersionMismatch => "version-mismatch",
            Self::WrongPassword => "wrong-password",
            Self::SecondFactorNeeded => "second-factor-needed",
            Self::SecondFactorRejected => "second-factor-rejected",
            Self::IdentityChanged { .. } => "identity-changed",
            Self::SecurityCheckFailed(_) => "security",
            Self::InUseByOther => "in-use-by-other",
            Self::EndedByRemoteUser => "ended-by-remote-user",
            Self::ConnectFailed => "connect-failed",
            Self::Remote(_) => "remote-error",
            Self::Internal(_) => "internal",
        }
    }

    /// Every reason code, for the UI's "every code has a message" test.
    pub const ALL_REASONS: [&'static str; 24] = [
        "agent-not-running",
        "agent-untrusted",
        "agent-disconnected",
        "agent-no-reply",
        "signal-offline",
        "too-many-sessions",
        "server-busy",
        "no-answer",
        "peer-offline",
        "peer-busy",
        "locked",
        "not-allowed",
        "no-password",
        "version-mismatch",
        "wrong-password",
        "second-factor-needed",
        "second-factor-rejected",
        "identity-changed",
        "security",
        "in-use-by-other",
        "ended-by-remote-user",
        "connect-failed",
        "remote-error",
        "internal",
    ];

    /// An IPC failure.
    pub(crate) fn ipc(e: IpcError) -> Self {
        match e {
            IpcError::AgentNotRunning => Self::AgentNotRunning,
            IpcError::PeerRejected(who) => Self::AgentUntrusted(who),
            IpcError::Timeout => Self::AgentNoReply,
            IpcError::Closed => Self::AgentDisconnected,
            IpcError::Refused(ErrorCode::SignalOffline) => Self::SignalOffline,
            IpcError::Refused(ErrorCode::RateLimited) => Self::TooManySessions,
            other => Self::Internal(other.to_string()),
        }
    }

    /// A code from the other side or the server (`ConnectReject`,
    /// `Hangup`, `Error`). `password_ok`: OPAQUE succeeded here, so an
    /// `AUTH_FAILED` is about the second factor (design §6.2).
    pub(crate) fn remote(
        from: Source,
        code: ErrorCode,
        retry_after_s: Option<u32>,
        password_ok: bool,
        gave_code: bool,
    ) -> Self {
        let retry_after_s = retry_after_s.filter(|s| *s > 0);
        match code {
            ErrorCode::PeerOffline | ErrorCode::PeerNotFound => Self::PeerOffline,
            ErrorCode::PeerBusy => Self::PeerBusy,
            // Only the agent counts failed logins.
            ErrorCode::RateLimited | ErrorCode::AuthLocked if from == Source::Agent => {
                Self::Locked { retry_after_s }
            }
            ErrorCode::RateLimited => Self::ServerBusy { retry_after_s },
            ErrorCode::NotAllowed | ErrorCode::UserDeclined => Self::NotAllowed,
            ErrorCode::AuthMethodUnavailable => Self::NoPassword,
            ErrorCode::ProtocolUnsupported | ErrorCode::UpgradeRequired => Self::VersionMismatch,
            ErrorCode::AuthFailed | ErrorCode::TotpRequired | ErrorCode::TotpInvalid
                if password_ok && from == Source::Agent =>
            {
                if gave_code {
                    Self::SecondFactorRejected
                } else {
                    Self::SecondFactorNeeded
                }
            }
            ErrorCode::FingerprintMismatch => {
                Self::SecurityCheckFailed("the other side's fingerprint check failed")
            }
            ErrorCode::InUseByOther => Self::InUseByOther,
            ErrorCode::EndedByLocalUser => Self::EndedByRemoteUser,
            ErrorCode::ConnectTimeout | ErrorCode::SessionTimeout => Self::NoAnswer,
            ErrorCode::IceFailed => Self::ConnectFailed,
            ErrorCode::SignalOffline => Self::SignalOffline,
            other => Self::Remote(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_are_listed_and_distinct() {
        let samples = [
            ConnectError::AgentNotRunning,
            ConnectError::AgentUntrusted(String::new()),
            ConnectError::AgentDisconnected,
            ConnectError::AgentNoReply,
            ConnectError::SignalOffline,
            ConnectError::TooManySessions,
            ConnectError::ServerBusy {
                retry_after_s: None,
            },
            ConnectError::NoAnswer,
            ConnectError::PeerOffline,
            ConnectError::PeerBusy,
            ConnectError::Locked {
                retry_after_s: None,
            },
            ConnectError::NotAllowed,
            ConnectError::NoPassword,
            ConnectError::VersionMismatch,
            ConnectError::WrongPassword,
            ConnectError::SecondFactorNeeded,
            ConnectError::SecondFactorRejected,
            ConnectError::IdentityChanged {
                old: [0; 32],
                new: [1; 32],
            },
            ConnectError::SecurityCheckFailed(""),
            ConnectError::InUseByOther,
            ConnectError::EndedByRemoteUser,
            ConnectError::ConnectFailed,
            ConnectError::Remote(ErrorCode::Internal),
            ConnectError::Internal(String::new()),
        ];
        let reasons: Vec<&str> = samples.iter().map(ConnectError::reason).collect();
        assert_eq!(reasons, ConnectError::ALL_REASONS);
        let mut unique = reasons.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), reasons.len());
    }

    #[test]
    fn a_wrong_password_is_never_taken_from_the_other_side() {
        use Source::{Agent, Server};
        let r = |from, ok, code| ConnectError::remote(from, ErrorCode::AuthFailed, None, ok, code);
        // Before KE2 nothing local has judged the password (design §6.2).
        assert_eq!(
            r(Agent, false, false),
            ConnectError::Remote(ErrorCode::AuthFailed)
        );
        assert_eq!(
            r(Server, false, false),
            ConnectError::Remote(ErrorCode::AuthFailed)
        );
        // After a local OPAQUE success, the agent is refusing the code.
        assert_eq!(r(Agent, true, false), ConnectError::SecondFactorNeeded);
        assert_eq!(r(Agent, true, true), ConnectError::SecondFactorRejected);
        // The server cannot speak for the agent.
        assert_eq!(
            r(Server, true, true),
            ConnectError::Remote(ErrorCode::AuthFailed)
        );
    }

    #[test]
    fn only_the_agent_can_report_a_lockout() {
        assert_eq!(
            ConnectError::remote(
                Source::Agent,
                ErrorCode::RateLimited,
                Some(900),
                false,
                false
            ),
            ConnectError::Locked {
                retry_after_s: Some(900)
            }
        );
        assert_eq!(
            ConnectError::remote(Source::Agent, ErrorCode::AuthLocked, Some(0), false, false),
            ConnectError::Locked {
                retry_after_s: None
            }
        );
        assert_eq!(
            ConnectError::remote(
                Source::Server,
                ErrorCode::RateLimited,
                Some(5),
                false,
                false
            ),
            ConnectError::ServerBusy {
                retry_after_s: Some(5)
            }
        );
        assert_eq!(
            ConnectError::remote(Source::Server, ErrorCode::AuthLocked, None, false, false),
            ConnectError::Remote(ErrorCode::AuthLocked)
        );
    }

    #[test]
    fn unknown_codes_are_kept() {
        assert_eq!(
            ConnectError::remote(Source::Agent, ErrorCode::ResumeRejected, None, true, false),
            ConnectError::Remote(ErrorCode::ResumeRejected)
        );
    }
}
