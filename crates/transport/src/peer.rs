//! The peer connection: negotiation, data channels, the video track and the
//! sender-side bandwidth estimate.

use crate::assembler::{Assembler, Output};
use crate::keyframe::KeyframeForwarder;
use crate::path::{Cand, Kind, LinkStats, PathInfo, Routes, Traffic, classify};
use crate::turn_bridge::{Dial, TurnBridge, parse_turn_url, platform_tls};
use crate::{
    Channel, Event, IceCandidate, IceServer, RelayTransport, Role, TransportConfig, TransportError,
    sdp_fingerprint,
};
use bytes::{Bytes, BytesMut};
use rtc::data_channel::RTCDataChannelInit;
use rtc::interceptor::{
    BandwidthEstimator, EstimatorStats, Gcc, NackGeneratorBuilder, NackResponderBuilder,
    PacketReport, Registry, Slot,
};
use rtc::media::Sample;
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::interceptor_registry::{
    CongestionFeedback, configure_congestion_control, register_default_interceptors,
};
use rtc::peer_connection::configuration::media_engine::{MIME_TYPE_H264, MediaEngine};
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::transport::{
    RTCIceCandidate, RTCIceCandidateInit, RTCIceCandidateType, RTCIceServer,
};
use rtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodingParameters, RTCRtpEncodingParameters, RtpCodecKind,
};
use rtc::rtp_transceiver::{RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtc::statistics::StatsSelector;
use rtc::statistics::report::{RTCStatsReport, RTCStatsReportEntry};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::sync::{Notify, mpsc};
use webrtc::data_channel::{DataChannel, DataChannelEvent};
use webrtc::media_stream::track_local::static_sample::TrackLocalStaticSample;
use webrtc::media_stream::track_local::{TrackLocal, TrackLocalEvent};
use webrtc::media_stream::track_remote::{TrackRemote, TrackRemoteEvent};
use webrtc::peer_connection::{
    PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCIceGatheringState,
    RTCPeerConnectionIceEvent, RTCPeerConnectionState,
};
use webrtc::rtp_transceiver::RtpSender;

const H264_FMTP: &str = "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=640034";
/// Pace at 2.5x the estimate so frame bursts drain quickly (ADR 0001).
const PACING_FACTOR: f64 = 2.5;
/// Minimum time between keyframe requests from the controller.
const PLI_INTERVAL: Duration = Duration::from_millis(300);
/// While still waiting for a keyframe, ask again this often (the request or
/// the keyframe itself may have been lost).
const PLI_RETRY: Duration = Duration::from_secs(1);
/// How long the controller waits for a retransmission (NACK) of a missing
/// packet before giving the frame up and asking for a keyframe. Covers one
/// intercontinental round trip; on a LAN retransmissions take a few ms.
const NACK_WAIT: Duration = Duration::from_millis(350);
/// How often the controller re-sends NACKs for still-missing packets.
const NACK_INTERVAL: Duration = Duration::from_millis(20);
const MAX_NACKS_PER_PACKET: u16 = 15;
/// Packets the agent keeps for retransmission (power of two; about 0.8 s at
/// 30 Mbit/s) and the controller tracks for NACKs.
const NACK_HISTORY: u16 = 4096;
/// How often the assembler checks for losses when no packet arrives.
const ASSEMBLER_TICK: Duration = Duration::from_millis(20);
/// Events queued for the application before the oldest are dropped.
const EVENT_QUEUE: usize = 1024;

type ChannelMap = Arc<Mutex<HashMap<Channel, Arc<dyn DataChannel>>>>;
type SharedRoutes = Arc<Mutex<Routes>>;
type RemoteVideo = Arc<Mutex<Option<Arc<dyn TrackRemote>>>>;

/// Wraps GCC and publishes its estimate; reports a pacing rate above it.
struct ReportingEstimator {
    inner: Gcc,
    target: Arc<AtomicU64>,
}

impl ReportingEstimator {
    fn publish(&self) {
        self.target
            .store(self.inner.target_bitrate() as u64, Ordering::Relaxed);
    }
}

impl BandwidthEstimator for ReportingEstimator {
    fn on_reports(&mut self, now: Instant, reports: &[PacketReport]) {
        self.inner.on_reports(now, reports);
        self.publish();
    }
    fn target_bitrate(&self) -> f64 {
        // The pacer paces at whatever this returns.
        self.inner.target_bitrate() * PACING_FACTOR
    }
    fn handle_timeout(&mut self, now: Instant) {
        self.inner.handle_timeout(now);
        self.publish();
    }
    fn poll_timeout(&self) -> Option<Instant> {
        self.inner.poll_timeout()
    }
    fn stats(&self) -> EstimatorStats {
        self.inner.stats()
    }
}

#[derive(Clone)]
struct Handler {
    events: mpsc::Sender<Event>,
    channels: ChannelMap,
    gathered: Arc<Notify>,
    remote_video: RemoteVideo,
    routes: SharedRoutes,
    /// The loopback socket was added for the bridges: its host candidate
    /// is of no use to the peer and is not sent.
    hide_loopback: bool,
}

fn emit(tx: &mpsc::Sender<Event>, e: Event) {
    // Never block the WebRTC driver on a slow application.
    let _ = tx.try_send(e);
}

#[async_trait::async_trait]
impl PeerConnectionEventHandler for Handler {
    async fn on_ice_candidate(&self, event: RTCPeerConnectionIceEvent) {
        if self.hide_loopback
            && event.candidate.typ == RTCIceCandidateType::Host
            && event
                .candidate
                .address
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
        {
            return;
        }
        if event.candidate.typ == RTCIceCandidateType::Relay {
            lock(&self.routes).add_candidate(
                &event.candidate.address,
                event.candidate.port,
                &event.url,
            );
        }
        if let Ok(init) = event.candidate.to_json() {
            emit(
                &self.events,
                Event::LocalCandidate(IceCandidate {
                    candidate: init.candidate,
                    sdp_mid: init.sdp_mid,
                    sdp_mline_index: init.sdp_mline_index,
                }),
            );
        }
    }

    async fn on_ice_gathering_state_change(&self, state: RTCIceGatheringState) {
        if state == RTCIceGatheringState::Complete {
            self.gathered.notify_waiters();
            emit(&self.events, Event::GatheringComplete);
        }
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        let e = match state {
            RTCPeerConnectionState::Connected => Event::Connected,
            RTCPeerConnectionState::Disconnected => Event::Disconnected,
            RTCPeerConnectionState::Failed => Event::Failed,
            RTCPeerConnectionState::Closed => Event::Closed,
            _ => return,
        };
        emit(&self.events, e);
    }

    async fn on_data_channel(&self, dc: Arc<dyn DataChannel>) {
        // Agent side: channels created by the controller. Unknown labels are
        // closed (`docs/protocol.md` §8.1).
        let label = dc.label().await.unwrap_or_default();
        let Some(ch) = Channel::from_label(&label) else {
            let _ = dc.close().await;
            return;
        };
        watch_channel(ch, dc, self.channels.clone(), self.events.clone());
    }

    async fn on_track(&self, track: Arc<dyn TrackRemote>) {
        // Controller side: the agent's video.
        *self.remote_video.lock().unwrap_or_else(|e| e.into_inner()) = Some(track.clone());
        tokio::spawn(receive_video(track, self.events.clone()));
    }
}

/// Forwards a data channel's events and registers it once open.
fn watch_channel(
    ch: Channel,
    dc: Arc<dyn DataChannel>,
    map: ChannelMap,
    events: mpsc::Sender<Event>,
) {
    tokio::spawn(async move {
        while let Some(ev) = dc.poll().await {
            match ev {
                DataChannelEvent::OnOpen => {
                    map.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(ch, dc.clone());
                    emit(&events, Event::ChannelOpen(ch));
                }
                DataChannelEvent::OnMessage(m) => {
                    emit(
                        &events,
                        Event::Data {
                            channel: ch,
                            data: m.data.to_vec(),
                        },
                    );
                }
                DataChannelEvent::OnClose => {
                    map.lock().unwrap_or_else(|e| e.into_inner()).remove(&ch);
                    break;
                }
                _ => {}
            }
        }
    });
}

/// Reassembles H.264 access units from RTP; on loss, asks for a keyframe.
async fn receive_video(track: Arc<dyn TrackRemote>, events: mpsc::Sender<Event>) {
    let ssrc = track.ssrcs().await.first().copied().unwrap_or(0);
    let mut asm = Assembler::new(NACK_WAIT);
    let mut tick = tokio::time::interval(ASSEMBLER_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The agent starts with a keyframe anyway: only ask if none came.
    let mut last_pli = Instant::now();
    loop {
        let out = tokio::select! {
            ev = track.poll() => {
                let Some(ev) = ev else { break };
                let TrackRemoteEvent::OnRtpPacket(p) = ev else {
                    continue;
                };
                asm.push(
                    Instant::now(),
                    p.header.sequence_number,
                    p.header.timestamp,
                    p.header.marker,
                    p.payload,
                )
            }
            _ = tick.tick() => asm.poll(Instant::now()),
        };
        let mut lost = false;
        for o in out {
            match o {
                Output::Frame {
                    data,
                    rtp_timestamp,
                } => emit(
                    &events,
                    Event::VideoFrame {
                        data,
                        rtp_timestamp,
                    },
                ),
                Output::Loss => lost = true,
            }
        }
        if lost {
            emit(&events, Event::VideoLoss);
        }
        let wait = if lost { PLI_INTERVAL } else { PLI_RETRY };
        if asm.needs_keyframe() && last_pli.elapsed() >= wait {
            last_pli = Instant::now();
            let pli = PictureLossIndication {
                sender_ssrc: 0,
                media_ssrc: ssrc,
            };
            let _ = track.write_rtcp(vec![Box::new(pli)]).await;
        }
    }
}

struct VideoOut {
    track: Arc<TrackLocalStaticSample>,
    ssrc: u32,
    sender: Option<Arc<dyn RtpSender>>,
    pt: Option<u8>,
}

pub struct Peer {
    role: Role,
    pc: Arc<dyn PeerConnection>,
    routes: SharedRoutes,
    /// Kept for the connection's lifetime; dropping one stops it.
    bridges: tokio::sync::Mutex<Vec<Bridged>>,
    allow_loopback_turn: bool,
    channels: ChannelMap,
    gathered: Arc<Notify>,
    events: mpsc::Sender<Event>,
    estimate: Arc<AtomicU64>,
    video: tokio::sync::Mutex<Option<VideoOut>>,
    remote_video: RemoteVideo,
}

impl Peer {
    /// Creates a peer; events arrive on the returned receiver.
    pub async fn new(
        cfg: TransportConfig,
    ) -> Result<(Peer, mpsc::Receiver<Event>), TransportError> {
        let (tx, rx) = mpsc::channel(EVENT_QUEUE);
        let mut me = MediaEngine::default();
        me.register_default_codecs()?;
        let estimate = Arc::new(AtomicU64::new(cfg.initial_bitrate_bps));
        let registry = match cfg.role {
            Role::Agent => {
                let est = ReportingEstimator {
                    inner: Gcc::new(
                        cfg.initial_bitrate_bps as f64,
                        cfg.min_bitrate_bps as f64,
                        cfg.max_bitrate_bps as f64,
                    ),
                    target: estimate.clone(),
                };
                let r = configure_congestion_control(
                    Registry::new(),
                    est,
                    CongestionFeedback::Twcc,
                    &mut me,
                )?;
                register_default_interceptors(r, &mut me)?
                    .with(Slot::from(14_000), KeyframeForwarder::default())
            }
            Role::Controller => register_default_interceptors(Registry::new(), &mut me)?,
        };
        // NACK (negotiated by the defaults above) with buffers sized for
        // screen video: a single keyframe can be hundreds of packets. These
        // replace the default interceptors in the same slots.
        let registry = registry
            .with(
                Slot::NackResponder,
                NackResponderBuilder::new().with_size(NACK_HISTORY).build(),
            )
            .with(
                Slot::NackGenerator,
                NackGeneratorBuilder::new()
                    .with_size(NACK_HISTORY)
                    .with_interval(NACK_INTERVAL)
                    .with_max_nacks_per_packet(MAX_NACKS_PER_PACKET)
                    .build(),
            );
        let mut routes = Routes::default();
        let mut bridges = Vec::new();
        let ice_servers = ice_servers(
            &cfg.ice_servers,
            &mut routes,
            cfg.allow_loopback_turn,
            &mut bridges,
            true,
        )
        .await;
        let routes: SharedRoutes = Arc::new(Mutex::new(routes));
        // The library binds a wildcard to each interface but never to
        // loopback, and a socket on another interface cannot (Windows) or
        // may not (the bridge's rule) reach 127.0.0.1: the bridges need a
        // loopback socket of their own for the TURN client to use.
        let mut udp_addrs = cfg.udp_addrs.clone();
        let has_loopback = udp_addrs.iter().any(|a| {
            a.parse::<std::net::SocketAddr>()
                .is_ok_and(|s| s.ip().is_loopback() && s.is_ipv4())
        });
        let hide_loopback = !bridges.is_empty() && !has_loopback;
        if hide_loopback {
            udp_addrs.push("127.0.0.1:0".into());
        }
        let config = RTCConfigurationBuilder::new()
            .with_ice_servers(ice_servers)
            .build();
        let channels: ChannelMap = Default::default();
        let gathered = Arc::new(Notify::new());
        let remote_video: RemoteVideo = Default::default();
        let handler = Handler {
            events: tx.clone(),
            channels: channels.clone(),
            gathered: gathered.clone(),
            remote_video: remote_video.clone(),
            routes: routes.clone(),
            hide_loopback,
        };
        // An ICE restart opens new sockets and allocates relays anew (design
        // §12.2): the old allocations may be gone from the server, and the
        // computer may be on another network. The old path is given up as
        // the restart begins.
        let settings = SettingEngineBuilder::new()
            .with_discard_local_candidates_during_ice_restart(true)
            .build();
        let pc: Arc<dyn PeerConnection> = Arc::new(
            PeerConnectionBuilder::new()
                .with_configuration(config)
                .with_setting_engine(settings)
                .with_media_engine(me)
                .with_interceptor_registry(registry)
                .with_handler(Arc::new(handler))
                .with_udp_addrs(udp_addrs)
                .build()
                .await?,
        );
        Ok((
            Peer {
                role: cfg.role,
                pc,
                routes,
                bridges: tokio::sync::Mutex::new(bridges),
                allow_loopback_turn: cfg.allow_loopback_turn,
                channels,
                gathered,
                events: tx,
                estimate,
                video: tokio::sync::Mutex::new(None),
                remote_video,
            },
            rx,
        ))
    }

    fn require(&self, role: Role) -> Result<(), TransportError> {
        if self.role == role {
            Ok(())
        } else {
            Err(TransportError::WrongRole(role))
        }
    }

    /// Controller: adds a receive-only video transceiver and the five data
    /// channels, and returns the offer SDP. Candidates follow as events.
    pub async fn create_offer(&self) -> Result<String, TransportError> {
        self.require(Role::Controller)?;
        self.pc
            .add_transceiver_from_kind(
                RtpCodecKind::Video,
                Some(RTCRtpTransceiverInit {
                    direction: RTCRtpTransceiverDirection::Recvonly,
                    ..Default::default()
                }),
            )
            .await?;
        for ch in Channel::ALL {
            let init = if ch.reliable() {
                None
            } else {
                Some(RTCDataChannelInit {
                    ordered: false,
                    max_retransmits: Some(0),
                    ..Default::default()
                })
            };
            let dc = self.pc.create_data_channel(ch.label(), init).await?;
            watch_channel(ch, dc, self.channels.clone(), self.events.clone());
        }
        let offer = self.pc.create_offer(None).await?;
        let sdp = offer.sdp.clone();
        self.pc.set_local_description(offer).await?;
        Ok(sdp)
    }

    /// Agent: applies the offer, attaches the video track, returns the answer.
    pub async fn accept_offer(&self, offer_sdp: &str) -> Result<String, TransportError> {
        self.require(Role::Agent)?;
        self.pc
            .set_remote_description(RTCSessionDescription::offer(offer_sdp.to_owned())?)
            .await?;
        let ssrc: u32 = rand_u32();
        let codec = RTCRtpCodec {
            mime_type: MIME_TYPE_H264.to_owned(),
            clock_rate: 90_000,
            channels: 0,
            sdp_fmtp_line: H264_FMTP.to_owned(),
            rtcp_feedback: vec![],
        };
        let track = Arc::new(TrackLocalStaticSample::new(
            Instant::now(),
            MediaStreamTrack::new(
                "rapport".into(),
                "screen".into(),
                "screen".into(),
                RtpCodecKind::Video,
                vec![RTCRtpEncodingParameters {
                    rtp_coding_parameters: RTCRtpCodingParameters {
                        ssrc: Some(ssrc),
                        ..Default::default()
                    },
                    codec,
                    ..Default::default()
                }],
            ),
        )?);
        let sender = self
            .pc
            .add_track(track.clone() as Arc<dyn TrackLocal>)
            .await?;
        // Keyframe requests from the controller (via KeyframeForwarder).
        {
            let track = track.clone();
            let events = self.events.clone();
            tokio::spawn(async move {
                while let Some(ev) = track.poll().await {
                    if let TrackLocalEvent::OnRtcpPacket(_) = ev {
                        emit(&events, Event::KeyframeRequested);
                    }
                }
            });
        }
        *self.video.lock().await = Some(VideoOut {
            track,
            ssrc,
            sender: Some(sender),
            pt: None,
        });
        let answer = self.pc.create_answer(None).await?;
        let sdp = answer.sdp.clone();
        self.pc.set_local_description(answer).await?;
        Ok(sdp)
    }

    /// Controller: applies the agent's answer.
    pub async fn accept_answer(&self, answer_sdp: &str) -> Result<(), TransportError> {
        self.require(Role::Controller)?;
        self.pc
            .set_remote_description(RTCSessionDescription::answer(answer_sdp.to_owned())?)
            .await?;
        Ok(())
    }

    pub async fn add_remote_candidate(&self, c: IceCandidate) -> Result<(), TransportError> {
        self.pc
            .add_ice_candidate(RTCIceCandidateInit {
                candidate: c.candidate,
                sdp_mid: c.sdp_mid,
                sdp_mline_index: c.sdp_mline_index,
                username_fragment: None,
                url: None,
            })
            .await?;
        Ok(())
    }

    /// Waits for candidate gathering to finish (non-trickle use, e.g. the
    /// LAN development mode), then returns the full local SDP.
    pub async fn local_sdp_after_gathering(
        &self,
        timeout: Duration,
    ) -> Result<String, TransportError> {
        let _ = tokio::time::timeout(timeout, self.gathered.notified()).await;
        self.pc
            .local_description()
            .await
            .map(|d| d.sdp)
            .ok_or_else(|| TransportError::WebRtc("no local description".into()))
    }

    /// Our DTLS certificate fingerprint, to be sealed into the signaling
    /// message (`docs/protocol.md` §6.6).
    pub async fn local_fingerprint(&self) -> Result<[u8; 32], TransportError> {
        let d = self
            .pc
            .local_description()
            .await
            .ok_or(TransportError::NoFingerprint)?;
        sdp_fingerprint(&d.sdp)
    }

    /// After DTLS is up: the peer's certificate must hash to `expected`
    /// (taken from the sealed message, not from the SDP the server saw).
    pub async fn verify_remote_fingerprint(
        &self,
        expected: &[u8; 32],
    ) -> Result<(), TransportError> {
        let sctp = self
            .pc
            .sctp()
            .await
            .ok_or(TransportError::FingerprintMismatch)?;
        let certs = sctp.transport().get_remote_certificates().await?;
        let leaf = certs.first().ok_or(TransportError::FingerprintMismatch)?;
        let actual: [u8; 32] = Sha256::digest(leaf).into();
        if bool::from(actual.ct_eq(expected)) {
            Ok(())
        } else {
            Err(TransportError::FingerprintMismatch)
        }
    }

    /// Sends one message on a data channel.
    pub async fn send(&self, ch: Channel, data: &[u8]) -> Result<(), TransportError> {
        let dc = self
            .channels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ch)
            .cloned()
            .ok_or(TransportError::ChannelNotOpen(ch))?;
        dc.send(BytesMut::from(data)).await?;
        Ok(())
    }

    /// Agent: sends one H.264 access unit (Annex-B).
    pub async fn send_video(&self, frame: &[u8], duration: Duration) -> Result<(), TransportError> {
        self.require(Role::Agent)?;
        let mut guard = self.video.lock().await;
        let v = guard
            .as_mut()
            .ok_or(TransportError::WrongRole(Role::Agent))?;
        if v.pt.is_none()
            && let Some(sender) = &v.sender
        {
            v.pt = sender
                .get_parameters()
                .await?
                .rtp_parameters
                .codecs
                .first()
                .map(|c| c.payload_type);
        }
        let pt =
            v.pt.ok_or_else(|| TransportError::WebRtc("no negotiated video codec".into()))?;
        v.track
            .sample_writer(v.ssrc, pt)
            .write_sample(&Sample {
                data: Bytes::copy_from_slice(frame),
                duration,
                ..Sample::new(Instant::now())
            })
            .await?;
        Ok(())
    }

    /// Agent: current bandwidth estimate in bit/s (the encoder targets ~85 %).
    pub fn bandwidth_estimate_bps(&self) -> u64 {
        self.estimate.load(Ordering::Relaxed)
    }

    /// Controller: asks the agent for a keyframe (PLI), e.g. after a decode
    /// error. Does nothing before the video track exists.
    pub async fn request_keyframe(&self) -> Result<(), TransportError> {
        self.require(Role::Controller)?;
        let track = self
            .remote_video
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(track) = track {
            let ssrc = track.ssrcs().await.first().copied().unwrap_or(0);
            let pli = PictureLossIndication {
                sender_ssrc: 0,
                media_ssrc: ssrc,
            };
            track.write_rtcp(vec![Box::new(pli)]).await?;
        }
        Ok(())
    }

    /// Controller: starts an ICE restart and returns the new offer SDP
    /// (`docs/protocol.md` §9.1). Its candidates follow as events.
    pub async fn ice_restart_offer(&self) -> Result<String, TransportError> {
        self.require(Role::Controller)?;
        self.pc.restart_ice().await?;
        let offer = self.pc.create_offer(None).await?;
        // The library still lists the candidates of the sockets that close
        // with the next line: the agent would only waste checks on them.
        let sdp = without_candidates(&offer.sdp);
        self.pc.set_local_description(offer).await?;
        Ok(sdp)
    }

    /// Agent: answers the controller's ICE restart offer (design §5.3). The
    /// DTLS session, tracks and data channels stay as they are.
    pub async fn accept_ice_restart(&self, offer_sdp: &str) -> Result<String, TransportError> {
        self.require(Role::Agent)?;
        self.pc
            .set_remote_description(RTCSessionDescription::offer(offer_sdp.to_owned())?)
            .await?;
        let answer = self.pc.create_answer(None).await?;
        let sdp = answer.sdp.clone();
        self.pc.set_local_description(answer).await?;
        Ok(sdp)
    }

    /// New ICE servers, e.g. refreshed TURN credentials (design §5.2 step
    /// 3): used for allocations from the next ICE restart on. The
    /// certificate and everything negotiated stay.
    pub async fn set_ice_servers(&self, servers: &[IceServer]) -> Result<(), TransportError> {
        let mut bridges = self.bridges.lock().await;
        let mut routes = Routes::default();
        let ice = ice_servers(
            servers,
            &mut routes,
            self.allow_loopback_turn,
            &mut bridges,
            false,
        )
        .await;
        lock(&self.routes).merge_servers(routes);
        // Everything else as it is: the certificate in particular, which
        // the library refuses to change.
        let old = self.pc.get_configuration().await;
        let config = RTCConfigurationBuilder::new()
            .with_ice_servers(ice)
            .with_ice_transport_policy(old.ice_transport_policy())
            .with_bundle_policy(old.bundle_policy())
            .with_rtcp_mux_policy(old.rtcp_mux_policy())
            .with_certificates(old.certificates().to_vec())
            .with_ice_candidate_pool_size(old.ice_candidate_pool_size());
        let config = if old.peer_identity().is_empty() {
            config
        } else {
            config.with_peer_identitys(old.peer_identity().to_owned())
        }
        .build();
        self.pc.set_configuration(config).await?;
        Ok(())
    }

    /// Whether ICE has a path now. An ICE restart takes it away at once, so
    /// a `Connected` event still queued from before one is told apart.
    pub async fn has_path(&self) -> bool {
        let Some(sctp) = self.pc.sctp().await else {
            return false;
        };
        let ice = sctp.transport().ice_transport();
        matches!(ice.get_selected_candidate_pair().await, Ok(Some(_)))
    }

    /// The path in use now (design §4.2); `None` before ICE has selected a
    /// candidate pair.
    pub async fn path(&self) -> Option<PathInfo> {
        let report = self.pc.get_stats(Instant::now(), StatsSelector::None).await;
        self.path_in(&report).await
    }

    /// What arrived on the path in use so far; it starts anew on another
    /// path. `None` without one.
    pub async fn traffic(&self) -> Option<Traffic> {
        let report = self.pc.get_stats(Instant::now(), StatsSelector::None).await;
        selected_pair_stats(&report).map(|p| Traffic {
            bytes: p.bytes_received,
            checks: p.responses_received,
        })
    }

    /// Counters for `PathReport` (design §4.3).
    pub async fn link_stats(&self) -> LinkStats {
        let report = self.pc.get_stats(Instant::now(), StatsSelector::None).await;
        let mut s = LinkStats {
            path: self.path_in(&report).await,
            ..Default::default()
        };
        if let Some(pair) = selected_pair_stats(&report) {
            s.bytes_sent = pair.bytes_sent;
            s.bytes_received = pair.bytes_received;
        }
        for e in report.iter() {
            match e {
                RTCStatsReportEntry::InboundRtp(i) => {
                    let r = &i.received_rtp_stream_stats;
                    s.video_packets_received += r.packets_received;
                    s.video_packets_lost += u64::try_from(r.packets_lost).unwrap_or(0);
                }
                RTCStatsReportEntry::RemoteInboundRtp(r) => {
                    let permille = (r.fraction_lost.clamp(0.0, 1.0) * 1000.0).round() as u32;
                    s.remote_loss_permille = Some(permille);
                }
                _ => {}
            }
        }
        s
    }

    async fn path_in(&self, report: &RTCStatsReport) -> Option<PathInfo> {
        let sctp = self.pc.sctp().await?;
        let pair = sctp
            .transport()
            .ice_transport()
            .get_selected_candidate_pair()
            .await
            .ok()??;
        let (local, remote) = (pair.local(), pair.remote());
        let (mut l, r) = (local_cand(local), cand(remote));
        let mut region = String::new();
        if l.kind == Kind::Relay {
            let (t, name) = lock(&self.routes)
                .relay_of(&local.address, local.port)
                .cloned()
                .unwrap_or((RelayTransport::Udp, String::new()));
            l.relay = Some(t);
            region = name;
        }
        let rtt = selected_pair_stats(report).map_or(0.0, |p| p.current_round_trip_time);
        Some(PathInfo {
            path: classify(&l, &r),
            relay: l.relay,
            relay_region: region,
            rtt_ms: (rtt > 0.0).then(|| (rtt * 1000.0).round() as u32),
            candidates: format!("{}/{}", l.kind.name(), r.kind.name()),
        })
    }

    pub async fn close(&self) -> Result<(), TransportError> {
        let r = self.pc.close().await;
        self.release();
        self.video.lock().await.take();
        r?;
        Ok(())
    }

    /// Breaks the reference cycle between the library and us: our event
    /// handler is owned by the connection's internals, and the channels and
    /// track it shares with us hold those internals in turn. The library
    /// does not reliably close the channels (which would empty the map),
    /// so without this every session's connection, with its media buffers,
    /// stayed allocated (~12 MB per loopback session; field report: agent
    /// memory grew ~100 MB per reconnect).
    fn release(&self) {
        self.channels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.remote_video
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        // Covers peers dropped without `close()`. The library keeps the
        // connection's driver running until it is closed, so close it too
        // (closing twice is harmless).
        self.release();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let pc = self.pc.clone();
            rt.spawn(async move {
                let _ = pc.close().await;
            });
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn selected_pair_stats(
    report: &RTCStatsReport,
) -> Option<&rtc::statistics::stats::ice_candidate_pair::RTCIceCandidatePairStats> {
    let id = &report.transport()?.selected_candidate_pair_id;
    match report.get(id)? {
        RTCStatsReportEntry::IceCandidatePair(p) => Some(p),
        _ => None,
    }
}

fn cand(c: &RTCIceCandidate) -> Cand {
    let kind = match c.typ {
        RTCIceCandidateType::Host => Kind::Host,
        RTCIceCandidateType::Relay => Kind::Relay,
        RTCIceCandidateType::Prflx => Kind::PeerReflexive,
        _ => Kind::ServerReflexive,
    };
    Cand {
        kind,
        ip: c.address.parse().ok(),
        relay: None,
    }
}

/// One of ours. The address of a reflexive candidate is the router's;
/// packets leave from its base, given as the related address.
fn local_cand(c: &RTCIceCandidate) -> Cand {
    let mut l = cand(c);
    if matches!(l.kind, Kind::ServerReflexive | Kind::PeerReflexive)
        && let Ok(base) = c.related_address.parse::<IpAddr>()
        && !base.is_unspecified()
    {
        l.ip = Some(base);
    }
    l
}

fn without_candidates(sdp: &str) -> String {
    sdp.split_inclusive('\n')
        .filter(|l| !l.starts_with("a=candidate:") && !l.starts_with("a=end-of-candidates"))
        .collect()
}

/// TCP/TLS TURN servers bridged per connection; more are ignored.
const MAX_BRIDGES: usize = 8;

/// The ICE servers as the library gets them: `turn:` over TCP and `turns:`
/// replaced by a local bridge each (design §3.2), every TURN server noted
/// in `routes` with its region.
/// `start: false` reuses existing bridges only (a TCP/TLS server without
/// one is left out): a bridge started later would have no loopback socket
/// of the library's to serve.
async fn ice_servers(
    servers: &[IceServer],
    routes: &mut Routes,
    allow_loopback: bool,
    bridges: &mut Vec<Bridged>,
    start: bool,
) -> Vec<RTCIceServer> {
    let mut out = Vec::new();
    for s in servers {
        let mut urls = Vec::new();
        for u in &s.urls {
            let Some(t) = parse_turn_url(u) else {
                urls.push(u.clone());
                continue;
            };
            if t.transport == RelayTransport::Udp {
                routes.add_server(t.host.clone(), t.port, t.transport, &s.region);
                urls.push(u.clone());
                continue;
            }
            if let Some((_, b)) = bridges.iter().find(|(k, _)| *k == t) {
                urls.push(b.url());
                continue;
            }
            if !start {
                tracing::warn!("a new TCP/TLS TURN server is used from the next connection on");
                continue;
            }
            if bridges.len() >= MAX_BRIDGES {
                tracing::warn!("too many TCP/TLS TURN servers; ignoring the rest");
                continue;
            }
            let tls = match t.transport {
                RelayTransport::Tls => match platform_tls() {
                    Some(c) => Some(c),
                    None => continue,
                },
                _ => None,
            };
            let dial = Dial {
                host: t.host.clone(),
                port: t.port,
                tls,
                reconnect_interval: crate::turn_bridge::RECONNECT_INTERVAL,
                sender_idle: crate::turn_bridge::SENDER_IDLE,
                allow_loopback,
            };
            match TurnBridge::start(dial).await {
                Ok(b) => {
                    routes.add_server("127.0.0.1".into(), b.port(), t.transport, &s.region);
                    urls.push(b.url());
                    bridges.push((t, b));
                }
                Err(e) => tracing::warn!("no TURN bridge for {}:{}: {e}", t.host, t.port),
            }
        }
        out.push(RTCIceServer {
            urls,
            username: s.username.clone(),
            credential: s.credential.clone(),
        });
    }
    out
}

type Bridged = (crate::turn_bridge::TurnUrl, TurnBridge);

/// SSRCs only need to be unique per session; derive one from the clock and
/// the process id without adding an RNG dependency here.
fn rand_u32() -> u32 {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mixed = t ^ (u128::from(std::process::id()) << 64);
    (mixed as u32) ^ ((mixed >> 32) as u32) ^ ((mixed >> 64) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn our_reflexive_candidate_counts_by_its_base() {
        let of = |typ, address: &str, base: &str| RTCIceCandidate {
            typ,
            address: address.into(),
            related_address: base.into(),
            ..Default::default()
        };
        let srflx = of(RTCIceCandidateType::Srflx, "203.0.113.9", "192.168.1.20");
        let ip = |c: Cand| c.ip.map(|ip| ip.to_string()).unwrap_or_default();
        assert_eq!(ip(local_cand(&srflx)), "192.168.1.20");
        // The peer's: we send to the address itself.
        assert_eq!(ip(cand(&srflx)), "203.0.113.9");
        // No base known.
        for base in ["", "0.0.0.0"] {
            let c = of(RTCIceCandidateType::Srflx, "203.0.113.9", base);
            assert_eq!(ip(local_cand(&c)), "203.0.113.9");
        }
        // A relay candidate's related address is not where it sends from.
        let relay = of(RTCIceCandidateType::Relay, "198.51.100.7", "192.168.1.20");
        assert_eq!(ip(local_cand(&relay)), "198.51.100.7");
    }
}
