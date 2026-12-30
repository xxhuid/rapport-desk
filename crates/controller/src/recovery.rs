//! The controller's part of recovering a broken connection
//! (`docs/stage2-ice-recovery-design.md` §5.2): ICE restart offers sealed
//! to the agent, its sealed answers checked against the certificate the
//! session started with, candidates both ways, refreshed relay credentials.
//!
//! When to restart is decided by the session layer
//! (`rapport_session::recovery`); this module does the messages.

use rapport_protocol::v1::{
    ErrorCode, IceCandidate as SealedCandidate, IceEndOfCandidates, PeerEnvelope, Sealed,
    SessionDescription, TurnCredentials, peer_envelope, sealed_payload,
};
use rapport_session::establish::{SealedChannel, check_description};
use rapport_session::log_limit::LogLimit;
use rapport_session::recovery::Attempts;
use rapport_transport::{IceCandidate, IceServer, Peer};
use std::time::Instant;
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::link::{Inbound, LocalSession};

/// Why recovery cannot go on: the session ends.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RecoveryError {
    /// The agent's answer names another DTLS certificate (security rule 2).
    #[error("security check failed: {0}")]
    Security(&'static str),
    /// A sealed message did not open, or was not one the agent may send.
    #[error("unexpected or damaged message ({0:?})")]
    Remote(ErrorCode),
    #[error("{0}")]
    Internal(&'static str),
}

/// Everything recovery needs from the session's setup.
pub struct Restarter {
    channel: SealedChannel,
    /// Ours, sent with every restart offer.
    own_fp: [u8; 32],
    /// The agent's, from the sealed answer the session started with.
    agent_fp: [u8; 32],
    attempts: Option<Attempts>,
    /// For lines about messages from signaling: it could send them without
    /// end.
    log: LogLimit,
}

impl std::fmt::Debug for Restarter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Restarter")
            .field("recovering", &self.attempts.is_some())
            .finish_non_exhaustive()
    }
}

impl Restarter {
    /// `channel` once the agent's DTLS certificate was verified: from here
    /// on signaling may lose messages, so gaps are accepted (`seq` never
    /// goes back) and a message that does not open is dropped.
    pub fn new(mut channel: SealedChannel, own_fp: [u8; 32], agent_fp: [u8; 32]) -> Self {
        channel.tolerate_loss();
        Self {
            channel,
            own_fp,
            agent_fp,
            attempts: None,
            log: LogLimit::default(),
        }
    }

    /// The session layer reported an interruption.
    pub fn begin(&mut self, now: Instant) {
        self.attempts = Some(Attempts::new(now));
    }

    /// The connection is back.
    pub fn end(&mut self) -> Option<u32> {
        self.attempts.take().map(|a| a.made())
    }

    pub fn is_recovering(&self) -> bool {
        self.attempts.is_some()
    }

    /// Sends the next ICE restart offer if one is due (design §12.3).
    /// `Ok(true)`: ICE was restarted, tell the session layer.
    pub async fn tick(
        &mut self,
        now: Instant,
        peer: &Peer,
        signal: &mut LocalSession,
    ) -> Result<bool, RecoveryError> {
        let Some(a) = self.attempts.as_mut() else {
            return Ok(false);
        };
        if !a.due(now) {
            return Ok(false);
        }
        let attempt = a.made();
        let sdp = peer
            .ice_restart_offer()
            .await
            .map_err(|_| RecoveryError::Internal("ICE restart offer failed"))?;
        let body = sealed_payload::Body::IceRestart(SessionDescription {
            sdp,
            dtls_fingerprint_sha256: self.own_fp.to_vec(),
        });
        let sealed = self.seal(body)?;
        // A failed send is like a lost one: the next attempt tries again.
        if signal
            .send(peer_envelope::Body::Sealed(sealed), Vec::new())
            .await
            .is_err()
        {
            tracing::debug!("ICE restart offer not handed to the local agent");
        }
        tracing::info!("ICE restart, attempt {attempt}");
        Ok(true)
    }

    /// A local candidate gathered during recovery goes to the agent.
    pub async fn on_local_candidate(
        &mut self,
        c: IceCandidate,
        signal: &mut LocalSession,
    ) -> Result<(), RecoveryError> {
        let sealed = self.seal(sealed_payload::Body::IceCandidate(SealedCandidate {
            candidate: c.candidate,
            sdp_mid: c.sdp_mid.unwrap_or_default(),
            sdp_mline_index: u32::from(c.sdp_mline_index.unwrap_or(0)),
        }))?;
        let _ = signal
            .send(peer_envelope::Body::Sealed(sealed), Vec::new())
            .await;
        Ok(())
    }

    pub async fn on_gathering_complete(
        &mut self,
        signal: &mut LocalSession,
    ) -> Result<(), RecoveryError> {
        let sealed = self.seal(sealed_payload::Body::IceEnd(IceEndOfCandidates {}))?;
        let _ = signal
            .send(peer_envelope::Body::Sealed(sealed), Vec::new())
            .await;
        Ok(())
    }

    /// A message for this session from the local agent.
    pub async fn on_inbound(&mut self, peer: &Peer, msg: Inbound) -> Result<(), RecoveryError> {
        match msg {
            Inbound::Envelope(env) => self.on_envelope(peer, env).await,
            // From the agent's refresh (`TurnRefresh`): for the next
            // allocations.
            Inbound::Turn(t) => {
                if peer.set_ice_servers(&ice_servers(t)).await.is_err() {
                    tracing::warn!("new relay credentials not applied");
                }
                Ok(())
            }
            // E.g. `PEER_OFFLINE`: the agent may come back within the 30 s
            // (design §5.2 step 8); the session layer gives up in time.
            Inbound::Error(e) => {
                // One for every message sent to an agent that is gone.
                let line = format!("signaling during the session: {:?}", e.code());
                if let Some(more) = self.log.check(Instant::now(), &line) {
                    tracing::info!("{line}{more}");
                }
                Ok(())
            }
        }
    }

    async fn on_envelope(&mut self, peer: &Peer, env: PeerEnvelope) -> Result<(), RecoveryError> {
        let Some(peer_envelope::Body::Sealed(first)) = env.body else {
            // Hangups over signaling are not believed once connected
            // (protocol §6.8): the control channel decides.
            return Ok(());
        };
        for s in std::iter::once(first).chain(env.piggyback_sealed) {
            self.on_sealed(peer, &s).await?;
        }
        Ok(())
    }

    async fn on_sealed(&mut self, peer: &Peer, sealed: &Sealed) -> Result<(), RecoveryError> {
        let body = match self.channel.open(sealed) {
            Ok(b) => b,
            // Forged, replayed or damaged on the way: signaling can do that,
            // and it must not end a working session (review of PR #68,
            // finding 3). The channel stays usable for genuine messages.
            Err(f) if self.channel.tolerates_loss() => {
                if let Some(more) = self.log.check(Instant::now(), &f.to_string()) {
                    tracing::warn!("security: sealed message from signaling dropped: {f}{more}");
                }
                return Ok(());
            }
            Err(f) => return Err(RecoveryError::Remote(f.code)),
        };
        match body {
            sealed_payload::Body::Answer(a) => {
                if check_description(&a).is_err() {
                    return Err(RecoveryError::Remote(ErrorCode::MalformedMessage));
                }
                // The same certificate as at the start, in the sealed field
                // and in the SDP (design §8 item 1).
                let sealed_ok = a.dtls_fingerprint_sha256.ct_eq(&self.agent_fp);
                let sdp_ok = match rapport_transport::sdp_fingerprint(&a.sdp) {
                    Ok(f) => f.ct_eq(&self.agent_fp),
                    Err(_) => 0.into(),
                };
                if !bool::from(sealed_ok & sdp_ok) {
                    return Err(RecoveryError::Security(
                        "ICE restart answer names another certificate",
                    ));
                }
                // Applied whenever an offer of ours is pending, also after
                // the connection came back on its own (finding 5): the agent
                // already uses the ICE credentials it names.
                if peer.accept_answer(&a.sdp).await.is_err() {
                    // Not the error text: it may quote the SDP. No offer
                    // pending: an earlier answer, perhaps a late one, was
                    // applied to the latest offer, whose own answer cannot be
                    // applied now. The next attempt goes out without waiting.
                    if let Some(a) = self.attempts.as_mut() {
                        let now = Instant::now();
                        tracing::info!(
                            "ICE restart answer not usable any more, {:.1} s after attempt {}",
                            a.since_last(now).as_secs_f64(),
                            a.made()
                        );
                        a.retry_now(now);
                    } else {
                        tracing::debug!("ICE restart answer not applied");
                    }
                } else if let Some(a) = self.attempts.as_mut() {
                    let now = Instant::now();
                    tracing::info!(
                        "ICE restart answer received, {:.1} s after attempt {}",
                        a.since_last(now).as_secs_f64(),
                        a.made()
                    );
                    a.answered(now);
                } else {
                    tracing::info!("ICE restart answer received after the connection was back");
                }
                Ok(())
            }
            sealed_payload::Body::IceCandidate(c) => {
                let c = IceCandidate {
                    candidate: c.candidate,
                    sdp_mid: (!c.sdp_mid.is_empty()).then_some(c.sdp_mid),
                    sdp_mline_index: u16::try_from(c.sdp_mline_index).ok(),
                };
                if peer.add_remote_candidate(c).await.is_err() {
                    tracing::debug!("remote candidate rejected");
                }
                Ok(())
            }
            sealed_payload::Body::IceEnd(_) => Ok(()),
            _ => Err(RecoveryError::Remote(ErrorCode::UnexpectedMessage)),
        }
    }

    /// Tests only: seals any message, to play a controller that lies.
    #[doc(hidden)]
    pub fn seal_for_tests(&mut self, body: sealed_payload::Body) -> Option<Sealed> {
        self.seal(body).ok()
    }

    fn seal(&mut self, body: sealed_payload::Body) -> Result<Sealed, RecoveryError> {
        self.channel
            .seal(body)
            .map_err(|_| RecoveryError::Internal("message could not be sealed"))
    }
}

pub(crate) fn ice_servers(t: TurnCredentials) -> Vec<IceServer> {
    t.servers
        .into_iter()
        .map(|s| IceServer {
            region: rapport_session::path::checked_region(s.region),
            urls: s.urls,
            username: t.username.clone(),
            credential: t.password.clone(),
        })
        .collect()
}
