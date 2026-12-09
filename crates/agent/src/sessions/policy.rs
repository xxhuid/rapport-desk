//! Control ownership (`docs/protocol.md` §6.9 rule 3,
//! `docs/stage2-agent-design.md` §6.5): what happens to the active
//! sessions when a new one has finished authentication. Pure function.
//!
//! Stage 2 keeps one active session. That is a rule here, not an assumption
//! in the session table: the input is a list, and a later "several viewers"
//! stage changes this function only.

use rapport_crypto::SessionId;
use rapport_crypto::identity::PUBLIC_KEY_LEN;

/// What the policy needs to know about an active session.
#[derive(Debug, Clone, Copy)]
pub struct ActiveSession {
    pub session: SessionId,
    pub controller_pk: [u8; PUBLIC_KEY_LEN],
    /// From `InputArbiter`: this session holds input and is operating.
    pub operating: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplaceReason {
    /// The old session was idle (including disconnected or recovering).
    Idle,
    /// The same controller connected again (restarted app, etc.).
    SameController,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Nothing active: the new session becomes active.
    Admit,
    /// End these sessions (`TAKEN_OVER`), then admit the new one.
    Replace(Vec<(SessionId, ReplaceReason)>),
    /// Someone else is operating: `Hangup{IN_USE_BY_OTHER}` to the new
    /// session; the active ones are not touched.
    RejectInUse,
}

/// Decides for a newly authenticated session from `controller_pk`.
pub fn decide(controller_pk: &[u8; PUBLIC_KEY_LEN], active: &[ActiveSession]) -> Decision {
    if active.is_empty() {
        return Decision::Admit;
    }
    // A session operated by another controller is never taken away. The
    // same controller replaces its own session even while operating.
    if active
        .iter()
        .any(|a| a.operating && a.controller_pk != *controller_pk)
    {
        return Decision::RejectInUse;
    }
    Decision::Replace(
        active
            .iter()
            .map(|a| {
                let reason = if a.controller_pk == *controller_pk {
                    ReplaceReason::SameController
                } else {
                    ReplaceReason::Idle
                };
                (a.session, reason)
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(n: u8) -> SessionId {
        SessionId::from_bytes(&[n; 16]).unwrap()
    }

    fn active(n: u8, pk: u8, operating: bool) -> ActiveSession {
        ActiveSession {
            session: sid(n),
            controller_pk: [pk; 32],
            operating,
        }
    }

    #[test]
    fn nothing_active_admits() {
        assert_eq!(decide(&[1; 32], &[]), Decision::Admit);
    }

    #[test]
    fn same_controller_replaces_even_while_operating() {
        for operating in [false, true] {
            assert_eq!(
                decide(&[1; 32], &[active(7, 1, operating)]),
                Decision::Replace(vec![(sid(7), ReplaceReason::SameController)])
            );
        }
    }

    #[test]
    fn other_controller_operating_rejects() {
        assert_eq!(
            decide(&[2; 32], &[active(7, 1, true)]),
            Decision::RejectInUse
        );
    }

    #[test]
    fn other_controller_idle_is_replaced() {
        assert_eq!(
            decide(&[2; 32], &[active(7, 1, false)]),
            Decision::Replace(vec![(sid(7), ReplaceReason::Idle)])
        );
    }

    #[test]
    fn several_active_sessions_are_handled_as_a_list() {
        assert_eq!(
            decide(&[2; 32], &[active(7, 1, false), active(8, 2, true)]),
            Decision::Replace(vec![
                (sid(7), ReplaceReason::Idle),
                (sid(8), ReplaceReason::SameController)
            ])
        );
        assert_eq!(
            decide(&[2; 32], &[active(7, 2, false), active(8, 1, true)]),
            Decision::RejectInUse
        );
    }
}
