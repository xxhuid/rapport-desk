//! A session's requests about the controller list
//! (`docs/stage2-trusted-devices-design.md` §3.3, §3.5): what to answer,
//! and when to ask the person at this computer first.
//!
//! The rules are the agent's own; the controller only asks. Every answer
//! that changed the list is in the audit log.

use std::sync::Arc;

use rapport_crypto::identity::PUBLIC_KEY_LEN;
use rapport_protocol::audit;
use rapport_protocol::v1::TrustOutcome;

use super::hooks::{AuditSink, note};
use crate::controllers::{AddedHow, ControllerList, Level, ListError, clean_name};

type Pk = [u8; PUBLIC_KEY_LEN];

/// How long the person at this computer has to answer.
pub const ASK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// The local user's answer to a trust prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Allow,
    Deny,
    /// Nobody answered in time.
    Timeout,
    /// No prompt can be shown (no shell, or another prompt is open).
    Unavailable,
}

/// Something the tray should say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustNotice {
    /// Self-join added a controller without asking. The device ID (the
    /// signed login at the server), not the name the controller chose:
    /// that one could pretend to be anything.
    SelfJoined { device_id: String },
}

/// What to do with a `TrustRequest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Answer(TrustOutcome, Option<TrustNotice>),
    /// Ask the person at this computer; input stays paused meanwhile.
    Ask {
        name: String,
    },
}

/// The facts about the session that the rules need (§3.3 rules 1 and 2).
#[derive(Debug, Clone, Copy)]
pub struct Standing {
    /// Logged in with the password (not as a trusted device).
    pub password: bool,
    /// The session holds this computer's input.
    pub operating: bool,
}

/// One session's view of the list.
pub struct Trust {
    pub list: Arc<ControllerList>,
    pub audit: Arc<dyn AuditSink>,
    pub pk: Pk,
    /// The controller's device ID (signed login at the server).
    pub device_id: String,
    pub peer: audit::Peer,
}

fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Trust {
    /// §3.3: the checks, then self-join or a prompt.
    pub fn on_request(&self, raw_name: &str, standing: Standing) -> Step {
        if !standing.password || !standing.operating {
            return Step::Answer(TrustOutcome::TrustNotAllowed, None);
        }
        let name = clean_name(raw_name, &self.device_id);
        let snapshot = self.list.snapshot();
        if snapshot.invalid.is_some() {
            return Step::Answer(TrustOutcome::TrustUnavailable, None);
        }
        if self.list.trusted_key(&self.pk).is_some() {
            return Step::Answer(TrustOutcome::TrustGranted, None);
        }
        let listed = snapshot
            .entries
            .iter()
            .any(|e| e.pk == audit::hex(&self.pk));
        if !listed && snapshot.entries.len() >= crate::controllers::MAX_ENTRIES {
            return Step::Answer(TrustOutcome::TrustListFull, None);
        }
        if snapshot.self_join {
            let outcome = self.add(&name, AddedHow::SelfJoin);
            let notice = (outcome == TrustOutcome::TrustGranted).then(|| TrustNotice::SelfJoined {
                device_id: self.device_id.clone(),
            });
            return Step::Answer(outcome, notice);
        }
        Step::Ask { name }
    }

    /// The person at this computer answered (or did not).
    pub fn on_answer(&self, name: &str, answer: Answer) -> TrustOutcome {
        match answer {
            Answer::Allow => self.add(name, AddedHow::LocalConfirm),
            Answer::Deny => TrustOutcome::TrustDeclined,
            Answer::Timeout => TrustOutcome::TrustTimeout,
            Answer::Unavailable => TrustOutcome::TrustUnavailable,
        }
    }

    fn add(&self, name: &str, how: AddedHow) -> TrustOutcome {
        match self
            .list
            .add_trusted(&self.pk, name, &self.device_id, how, now_s())
        {
            Ok(crate::controllers::Added::AlreadyTrusted) => TrustOutcome::TrustGranted,
            Ok(_) => {
                note(
                    &*self.audit,
                    audit::Event::TrustedDeviceAdded {
                        controller: self.peer.clone(),
                        how: match how {
                            AddedHow::SelfJoin => audit::TrustAdded::SelfJoin,
                            _ => audit::TrustAdded::LocalConfirm,
                        },
                    },
                );
                TrustOutcome::TrustGranted
            }
            Err(ListError::Full) => TrustOutcome::TrustListFull,
            Err(e) => {
                tracing::warn!("cannot add a trusted device: {e}");
                TrustOutcome::TrustUnavailable
            }
        }
    }

    /// §3.5: the controller removes itself. Not being listed is no error.
    pub fn remove_self(&self) -> TrustOutcome {
        match self.list.remove(&self.pk) {
            Ok(e) => {
                let event = match e.level {
                    Level::Trusted => audit::Event::TrustedDeviceRemoved {
                        controller: self.peer.clone(),
                        how: audit::TrustRemoved::RemovedByController,
                    },
                    Level::Allowed => audit::Event::ControllerListChanged {
                        change: audit::ListChange::Removed,
                        controller: Some(self.peer.clone()),
                    },
                };
                note(&*self.audit, event);
                TrustOutcome::TrustRemoved
            }
            Err(ListError::NotFound) => TrustOutcome::TrustRemoved,
            Err(e) => {
                tracing::warn!("cannot remove a controller: {e}");
                TrustOutcome::TrustUnavailable
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controllers::OptionContext;
    use rapport_crypto::IdentityKey;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Log(Mutex<Vec<audit::Event>>);

    impl AuditSink for Log {
        fn record(&self, event: audit::Event) -> Result<(), crate::audit::AuditError> {
            self.0.lock().unwrap().push(event);
            Ok(())
        }
    }

    const ID: &str = "12345678903";

    fn trust() -> (Trust, Arc<Log>) {
        let key = Arc::new(IdentityKey::generate().unwrap());
        let controller = IdentityKey::generate().unwrap().public_key().to_bytes();
        let log = Arc::new(Log::default());
        let t = Trust {
            list: Arc::new(ControllerList::memory(key)),
            audit: log.clone(),
            pk: controller,
            device_id: ID.into(),
            peer: audit::Peer::new(ID, &controller, None, None),
        };
        (t, log)
    }

    const OPERATING: Standing = Standing {
        password: true,
        operating: true,
    };

    #[test]
    fn only_an_operating_password_session_may_ask() {
        let (t, _) = trust();
        for s in [
            Standing {
                password: false,
                operating: true,
            },
            Standing {
                password: true,
                operating: false,
            },
        ] {
            assert_eq!(
                t.on_request("x", s),
                Step::Answer(TrustOutcome::TrustNotAllowed, None)
            );
        }
    }

    #[test]
    fn asks_and_adds_when_allowed() {
        let (t, log) = trust();
        let Step::Ask { name } = t.on_request(" Laptop\n", OPERATING) else {
            panic!("should ask");
        };
        assert_eq!(name, "Laptop");
        assert_eq!(
            t.on_answer(&name, Answer::Deny),
            TrustOutcome::TrustDeclined
        );
        assert_eq!(
            t.on_answer(&name, Answer::Timeout),
            TrustOutcome::TrustTimeout
        );
        assert!(t.list.trusted_key(&t.pk).is_none());
        assert!(log.0.lock().unwrap().is_empty());
        assert_eq!(
            t.on_answer(&name, Answer::Allow),
            TrustOutcome::TrustGranted
        );
        assert!(t.list.trusted_key(&t.pk).is_some());
        assert!(matches!(
            log.0.lock().unwrap()[..],
            [audit::Event::TrustedDeviceAdded {
                how: audit::TrustAdded::LocalConfirm,
                ..
            }]
        ));
        // Asking again: already trusted, no prompt.
        assert_eq!(
            t.on_request("x", OPERATING),
            Step::Answer(TrustOutcome::TrustGranted, None)
        );
    }

    #[test]
    fn self_join_adds_without_asking() {
        let (t, log) = trust();
        t.list
            .set_self_join(
                true,
                OptionContext {
                    totp_enabled: true,
                    remote_session_active: false,
                },
            )
            .unwrap();
        assert_eq!(
            t.on_request("", OPERATING),
            Step::Answer(
                TrustOutcome::TrustGranted,
                Some(TrustNotice::SelfJoined {
                    device_id: ID.into()
                })
            )
        );
        assert!(matches!(
            log.0.lock().unwrap()[..],
            [audit::Event::TrustedDeviceAdded {
                how: audit::TrustAdded::SelfJoin,
                ..
            }]
        ));
    }

    #[test]
    fn full_list_is_refused_before_asking() {
        let (t, _) = trust();
        for n in 0..crate::controllers::MAX_ENTRIES {
            let pk = IdentityKey::from_secret_bytes(&[n as u8 + 1; 32])
                .unwrap()
                .public_key()
                .to_bytes();
            t.list.add_allowed(&pk, "", ID, 0).unwrap();
        }
        assert_eq!(
            t.on_request("x", OPERATING),
            Step::Answer(TrustOutcome::TrustListFull, None)
        );
    }

    #[test]
    fn remove_self_removes_only_this_controller() {
        let (t, log) = trust();
        assert_eq!(t.remove_self(), TrustOutcome::TrustRemoved);
        assert!(log.0.lock().unwrap().is_empty());
        t.on_answer("x", Answer::Allow);
        let other = IdentityKey::generate().unwrap().public_key().to_bytes();
        t.list.add_allowed(&other, "", ID, 0).unwrap();
        assert_eq!(t.remove_self(), TrustOutcome::TrustRemoved);
        assert!(t.list.trusted_key(&t.pk).is_none());
        assert_eq!(t.list.snapshot().entries.len(), 1);
        assert!(matches!(
            log.0.lock().unwrap().last(),
            Some(audit::Event::TrustedDeviceRemoved {
                how: audit::TrustRemoved::RemovedByController,
                ..
            })
        ));
    }
}
