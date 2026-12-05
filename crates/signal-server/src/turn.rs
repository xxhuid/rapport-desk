//! TURN credentials for coturn `use-auth-secret` (`docs/protocol.md` §6.5).
//!
//! ```text
//! username = "<expires_at_s>:<base64url(session_id)>:<C|A>"
//! password = base64(HMAC-SHA1(turn_secret, username))
//! ```

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use rapport_protocol::v1::{TurnCredentials, TurnServer};
use sha1::Sha1;

use crate::config::{TurnSecret, TurnServerConfig};

/// Which side the credentials are for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Controller,
    Agent,
}

impl Side {
    fn tag(self) -> &'static str {
        match self {
            Side::Controller => "C",
            Side::Agent => "A",
        }
    }
}

pub fn credentials(
    secret: &TurnSecret,
    servers: &[TurnServerConfig],
    session_id: &[u8],
    side: Side,
    expires_at_s: u64,
) -> TurnCredentials {
    let username = format!(
        "{expires_at_s}:{}:{}",
        URL_SAFE_NO_PAD.encode(session_id),
        side.tag()
    );
    // HMAC accepts keys of any length, so this cannot fail.
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts keys of any length");
    mac.update(username.as_bytes());
    let password = STANDARD.encode(mac.finalize().as_bytes());
    TurnCredentials {
        session_id: session_id.to_vec(),
        username,
        password,
        expires_at_s,
        servers: servers
            .iter()
            .map(|s| TurnServer {
                region: s.region.clone(),
                urls: s.urls.clone(),
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_coturn_rest_api_format() {
        // Reference computed with Python:
        // base64(hmac.new(b"north", b"1700000600:AQEBAQEBAQEBAQEBAQEBAQ:C", sha1).digest())
        let c = credentials(
            &TurnSecret::new(b"north".to_vec()),
            &[TurnServerConfig {
                region: "usw".into(),
                urls: vec!["turn:t.example:3478".into()],
            }],
            &[1; 16],
            Side::Controller,
            1_700_000_600,
        );
        assert_eq!(c.username, "1700000600:AQEBAQEBAQEBAQEBAQEBAQ:C");
        assert_eq!(c.password, "IzR8MFm1L5n2Yz93k8Tq4tj1RtA=");
        assert_eq!(c.expires_at_s, 1_700_000_600);
        assert_eq!(c.servers.len(), 1);
        let a = credentials(
            &TurnSecret::new(b"north".to_vec()),
            &[],
            &[1; 16],
            Side::Agent,
            1_700_000_600,
        );
        assert!(a.username.ends_with(":A"));
        assert_ne!(a.password, c.password);
    }
}
