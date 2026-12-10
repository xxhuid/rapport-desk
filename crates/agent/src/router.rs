//! Routes signaling messages to the session they belong to
//! (`docs/stage2-agent-design.md` §5.4).
//!
//! One signaling connection serves two kinds of sessions:
//! * **incoming**: a controller connects to this device (this device is A);
//! * **local**: the controller on this computer, talking through IPC (task
//!   2.5), connects to another device (this device carries C's messages).
//!
//! The router only decides where a message goes. It never treats the
//! signaling server's word as proof of anything: `from_device_id` is
//! checked against the session's peer as a second line of defence, the real
//! guarantee comes from the sealed messages.

use std::collections::HashMap;

use rapport_protocol::v1::{PeerEnvelope, peer_envelope::Body};

pub const SESSION_ID_LEN: usize = 16;
type Sid = [u8; SESSION_ID_LEN];

/// Identifies a local controller connection (an IPC client, task 2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LocalId(pub u64);

#[derive(Debug, PartialEq)]
pub enum Route {
    /// A `ConnectRequest` for a session nobody knows yet: a controller
    /// connecting to this device.
    NewIncoming(PeerEnvelope),
    /// A message for an incoming session already registered.
    Incoming(PeerEnvelope),
    /// A message for a session the local controller started.
    Local(LocalId, PeerEnvelope),
    Drop(&'static str),
}

/// Where a session-scoped message that is not an envelope (`TurnCredentials`,
/// `Error`) goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    Incoming,
    Local(LocalId),
}

#[derive(Debug)]
struct LocalRoute {
    owner: LocalId,
    target_device_id: String,
    /// Its `ConnectRequest` went out (only one, and first).
    requested: bool,
}

#[derive(Debug, Default)]
pub struct Router {
    /// Incoming sessions → the controller's device ID.
    incoming: HashMap<Sid, String>,
    local: HashMap<Sid, LocalRoute>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RegisterError {
    BadSessionId,
    Duplicate,
}

fn sid(bytes: &[u8]) -> Option<Sid> {
    bytes.try_into().ok()
}

impl Router {
    pub fn route(&self, env: PeerEnvelope) -> Route {
        let Some(id) = sid(&env.session_id) else {
            return Route::Drop("session ID is not 16 bytes");
        };
        let is_request = matches!(env.body, Some(Body::ConnectRequest(_)));
        if let Some(peer) = self.incoming.get(&id) {
            if is_request {
                return Route::Drop("ConnectRequest for an existing session");
            }
            if *peer != env.from_device_id {
                return Route::Drop("sender is not the session's controller");
            }
            return Route::Incoming(env);
        }
        if let Some(r) = self.local.get(&id) {
            if is_request {
                return Route::Drop("ConnectRequest for a session this computer started");
            }
            if r.target_device_id != env.from_device_id {
                return Route::Drop("sender is not the session's target");
            }
            return Route::Local(r.owner, env);
        }
        if is_request {
            if env.from_device_id.is_empty() {
                return Route::Drop("ConnectRequest without a sender");
            }
            Route::NewIncoming(env)
        } else {
            Route::Drop("unknown session")
        }
    }

    /// The owner of a session, for `TurnCredentials` and `Error` messages.
    pub fn owner(&self, session_id: &[u8]) -> Option<Owner> {
        let id = sid(session_id)?;
        if self.incoming.contains_key(&id) {
            Some(Owner::Incoming)
        } else {
            self.local.get(&id).map(|r| Owner::Local(r.owner))
        }
    }

    fn taken(&self, id: &Sid) -> bool {
        self.incoming.contains_key(id) || self.local.contains_key(id)
    }

    /// Registers an incoming session once its `ConnectRequest` is answered.
    pub fn add_incoming(
        &mut self,
        session_id: &[u8],
        controller_device_id: &str,
    ) -> Result<(), RegisterError> {
        let id = sid(session_id).ok_or(RegisterError::BadSessionId)?;
        if self.taken(&id) {
            return Err(RegisterError::Duplicate);
        }
        self.incoming.insert(id, controller_device_id.to_owned());
        Ok(())
    }

    pub fn remove_incoming(&mut self, session_id: &[u8]) {
        if let Some(id) = sid(session_id) {
            self.incoming.remove(&id);
        }
    }

    /// Registers a session the local controller starts, before its
    /// `ConnectRequest` goes out.
    pub fn add_local(
        &mut self,
        session_id: &[u8],
        owner: LocalId,
        target_device_id: &str,
    ) -> Result<(), RegisterError> {
        let id = sid(session_id).ok_or(RegisterError::BadSessionId)?;
        if self.taken(&id) {
            return Err(RegisterError::Duplicate);
        }
        self.local.insert(
            id,
            LocalRoute {
                owner,
                target_device_id: target_device_id.to_owned(),
                requested: false,
            },
        );
        Ok(())
    }

    pub fn remove_local(&mut self, session_id: &[u8]) {
        if let Some(id) = sid(session_id) {
            self.local.remove(&id);
        }
    }

    /// Forgets every session of a local controller that went away.
    pub fn remove_local_owner(&mut self, owner: LocalId) {
        self.local.retain(|_, r| r.owner != owner);
    }

    /// The owner and target of a local session, and whether its
    /// `ConnectRequest` went out.
    pub fn local(&self, session_id: &[u8]) -> Option<(LocalId, &str, bool)> {
        let r = self.local.get(&sid(session_id)?)?;
        Some((r.owner, r.target_device_id.as_str(), r.requested))
    }

    pub fn set_requested(&mut self, session_id: &[u8]) {
        if let Some(r) = sid(session_id).and_then(|id| self.local.get_mut(&id)) {
            r.requested = true;
        }
    }

    /// Local sessions of `owner`, and of all local controllers.
    pub fn local_counts(&self, owner: LocalId) -> (usize, usize) {
        let mine = self.local.values().filter(|r| r.owner == owner).count();
        (mine, self.local.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rapport_protocol::v1::Hangup;

    fn env(sid: u8, from: &str, body: Body) -> PeerEnvelope {
        PeerEnvelope {
            session_id: vec![sid; 16],
            from_device_id: from.into(),
            to_device_id: "me".into(),
            body: Some(body),
            ..Default::default()
        }
    }

    fn request(sid: u8, from: &str) -> PeerEnvelope {
        env(sid, from, Body::ConnectRequest(vec![1, 2, 3]))
    }

    fn hangup(sid: u8, from: &str) -> PeerEnvelope {
        env(sid, from, Body::Hangup(Hangup::default()))
    }

    #[test]
    fn new_request_then_incoming_session() {
        let mut r = Router::default();
        assert!(matches!(r.route(request(1, "ctl")), Route::NewIncoming(_)));
        r.add_incoming(&[1; 16], "ctl").unwrap();
        assert!(matches!(r.route(hangup(1, "ctl")), Route::Incoming(_)));
        assert_eq!(r.owner(&[1; 16]), Some(Owner::Incoming));
        // Someone else cannot speak for the controller, nor restart the session.
        assert!(matches!(r.route(hangup(1, "other")), Route::Drop(_)));
        assert!(matches!(r.route(request(1, "ctl")), Route::Drop(_)));
        r.remove_incoming(&[1; 16]);
        assert!(matches!(
            r.route(hangup(1, "ctl")),
            Route::Drop("unknown session")
        ));
    }

    #[test]
    fn local_sessions_do_not_mix_with_incoming() {
        let mut r = Router::default();
        r.add_local(&[2; 16], LocalId(7), "target").unwrap();
        assert_eq!(
            r.route(hangup(2, "target")),
            Route::Local(LocalId(7), hangup(2, "target"))
        );
        assert!(matches!(r.route(hangup(2, "intruder")), Route::Drop(_)));
        // A ConnectRequest reusing the local session's ID is not a new session.
        assert!(matches!(r.route(request(2, "target")), Route::Drop(_)));
        assert_eq!(r.add_incoming(&[2; 16], "x"), Err(RegisterError::Duplicate));
        assert_eq!(r.owner(&[2; 16]), Some(Owner::Local(LocalId(7))));
        r.add_local(&[3; 16], LocalId(7), "t2").unwrap();
        r.add_local(&[4; 16], LocalId(8), "t3").unwrap();
        r.remove_local_owner(LocalId(7));
        assert_eq!(r.owner(&[2; 16]), None);
        assert_eq!(r.owner(&[3; 16]), None);
        assert_eq!(r.owner(&[4; 16]), Some(Owner::Local(LocalId(8))));
        r.remove_local(&[4; 16]);
        assert_eq!(r.owner(&[4; 16]), None);
    }

    #[test]
    fn malformed_envelopes_are_dropped() {
        let r = Router::default();
        let mut short = request(1, "ctl");
        short.session_id = vec![1; 15];
        assert!(matches!(r.route(short), Route::Drop(_)));
        assert!(matches!(r.route(request(1, "")), Route::Drop(_)));
        assert!(matches!(
            r.route(hangup(9, "ctl")),
            Route::Drop("unknown session")
        ));
        let mut empty = hangup(9, "ctl");
        empty.body = None;
        assert!(matches!(r.route(empty), Route::Drop(_)));
        assert_eq!(r.owner(&[0; 3]), None);
    }

    #[test]
    fn registration_checks() {
        let mut r = Router::default();
        assert_eq!(
            r.add_incoming(&[1; 8], "x"),
            Err(RegisterError::BadSessionId)
        );
        r.add_incoming(&[1; 16], "x").unwrap();
        assert_eq!(r.add_incoming(&[1; 16], "x"), Err(RegisterError::Duplicate));
        assert_eq!(
            r.add_local(&[1; 16], LocalId(1), "x"),
            Err(RegisterError::Duplicate)
        );
    }
}
