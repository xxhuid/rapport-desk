//! How a stage 1 LAN development session connects (`dev-lan` feature,
//! removed in task 2.19): offer, pairing code over TCP, answer. Once the
//! connection is up, [`crate::session::run`] takes over, as it will for the
//! signaling flow (`docs/stage2-client-design.md` §9).

use crate::commands::{Failure, Reason, internal};
use crate::session;
use rapport_crypto::SessionId;
use rapport_session::dev_lan;
use rapport_transport::{Peer, Role, TransportConfig, sdp_fingerprint};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tauri::AppHandle;

fn parse_target(host: &str) -> (String, u16) {
    match host.parse::<SocketAddr>() {
        Ok(a) => (a.ip().to_string(), a.port()),
        Err(_) => (host.to_owned(), dev_lan::DEFAULT_PORT),
    }
}

/// Pairs with the agent at `host` and starts the session.
pub async fn connect(
    app: AppHandle,
    host: &str,
    code: &str,
    view_only: bool,
) -> Result<SessionId, Failure> {
    // Local only: the LAN pairing has no session ID of its own.
    let id = SessionId::random().map_err(internal)?;
    let (peer, events) = Peer::new(TransportConfig::new(Role::Controller))
        .await
        .map_err(internal)?;
    let peer = Arc::new(peer);
    peer.create_offer().await.map_err(internal)?;
    let offer = peer
        .local_sdp_after_gathering(Duration::from_secs(10))
        .await
        .map_err(internal)?;

    let (target, port) = parse_target(host);
    let code = code.to_owned();
    tracing::info!("pairing with {target}:{port}");
    let answer = tokio::task::spawn_blocking(move || {
        dev_lan::controller_pair((target.as_str(), port), &code, &offer)
    })
    .await
    .map_err(internal)?
    .map_err(pairing_failure)?;
    peer.accept_answer(&answer).await.map_err(internal)?;
    let expected_fp = sdp_fingerprint(&answer).map_err(|e| Failure::with(Reason::Security, e))?;

    session::run(
        app,
        id,
        peer,
        events,
        Vec::new(),
        Some(expected_fp),
        None,
        None,
        view_only,
    )
    .await?;
    Ok(id)
}

/// Pairing errors the user can act on get their own reason (and no English
/// detail); anything else stays a generic pairing failure with the detail.
fn pairing_failure(e: std::io::Error) -> Failure {
    use std::io::ErrorKind as K;
    match e.kind() {
        K::PermissionDenied => Failure::new(Reason::WrongPairingCode),
        K::ConnectionRefused
        | K::TimedOut
        | K::HostUnreachable
        | K::NetworkUnreachable
        | K::AddrNotAvailable => Failure::new(Reason::AgentUnreachable),
        _ => Failure::with(Reason::PairingFailed, e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_errors_get_actionable_reasons() {
        use std::io::{Error, ErrorKind};
        let r = |k| pairing_failure(Error::new(k, "x"));
        let wrong = r(ErrorKind::PermissionDenied);
        assert_eq!(wrong.reason, Reason::WrongPairingCode.code());
        assert!(wrong.detail.is_none());
        for k in [ErrorKind::ConnectionRefused, ErrorKind::TimedOut] {
            assert_eq!(r(k).reason, Reason::AgentUnreachable.code());
        }
        let other = pairing_failure(Error::other("malformed reply"));
        assert_eq!(other.reason, Reason::PairingFailed.code());
        assert_eq!(other.detail.as_deref(), Some("malformed reply"));
    }

    #[test]
    fn target_defaults_to_the_dev_lan_port() {
        assert_eq!(
            parse_target("192.168.1.23"),
            ("192.168.1.23".into(), dev_lan::DEFAULT_PORT)
        );
        assert_eq!(parse_target("10.0.0.5:5000"), ("10.0.0.5".into(), 5000));
        assert_eq!(parse_target("[::1]:47601"), ("::1".into(), 47601));
        assert_eq!(
            parse_target("agent.lan"),
            ("agent.lan".into(), dev_lan::DEFAULT_PORT)
        );
    }
}
