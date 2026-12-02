//! webrtc-rs (0.21) prototype: A sends video + data, B receives and echoes.

use crate::netem::{self, Netem};
use crate::workload::{self, Shared, Workload};
use anyhow::{Context, Result, anyhow};
use bytes::{Bytes, BytesMut};
use rtc::data_channel::RTCDataChannelInit;
use rtc::interceptor::{BandwidthEstimator, EstimatorStats, Gcc, PacketReport, Registry};
use rtc::media::Sample;
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::interceptor_registry::{
    CongestionFeedback, configure_congestion_control, register_default_interceptors,
};
use rtc::peer_connection::configuration::media_engine::{MIME_TYPE_H264, MediaEngine};
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodingParameters, RTCRtpEncodingParameters, RtpCodecKind,
};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use webrtc::data_channel::{DataChannel, DataChannelEvent};
use webrtc::media_stream::track_local::TrackLocal;
use webrtc::media_stream::track_local::static_sample::TrackLocalStaticSample;
use webrtc::media_stream::track_remote::{TrackRemote, TrackRemoteEvent};
use webrtc::peer_connection::{
    PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCIceGatheringState,
    RTCPeerConnectionState,
};

const H264_FMTP: &str = "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f";

struct ReportingEstimator {
    inner: Gcc,
    target: Arc<AtomicU64>,
    /// The pacer paces at whatever `target_bitrate` returns. libwebrtc paces
    /// at 2.5x the estimate so frame bursts drain quickly; webrtc-rs paces at
    /// 1x. This factor lets the experiment compare both (WRTC_PACING env).
    pacing_factor: f64,
}
impl ReportingEstimator {
    fn publish(&self) {
        self.target.store(self.inner.target_bitrate().to_bits(), Ordering::Relaxed);
    }
}
impl BandwidthEstimator for ReportingEstimator {
    fn on_reports(&mut self, now: Instant, reports: &[PacketReport]) {
        self.inner.on_reports(now, reports);
        self.publish();
    }
    fn target_bitrate(&self) -> f64 {
        self.inner.target_bitrate() * self.pacing_factor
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
    rec: Shared,
    gathered: mpsc::Sender<()>,
    connected: mpsc::Sender<()>,
    is_receiver: bool,
}

#[async_trait::async_trait]
impl PeerConnectionEventHandler for Handler {
    async fn on_ice_gathering_state_change(&self, state: RTCIceGatheringState) {
        if state == RTCIceGatheringState::Complete {
            let _ = self.gathered.try_send(());
        }
    }
    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        if state == RTCPeerConnectionState::Connected {
            let _ = self.connected.try_send(());
        }
        if state == RTCPeerConnectionState::Failed {
            self.rec.lock().unwrap().errors.push(format!("connection {state}"));
        }
    }
    async fn on_data_channel(&self, dc: Arc<dyn DataChannel>) {
        if !self.is_receiver {
            return;
        }
        let rec = self.rec.clone();
        tokio::spawn(async move {
            let label = dc.label().await.unwrap_or_default();
            while let Some(ev) = dc.poll().await {
                if let DataChannelEvent::OnMessage(msg) = ev {
                    if label == "control" {
                        // Echo pings back.
                        let _ = dc.send(msg.data).await;
                    } else {
                        rec.lock().unwrap().unreliable_received += 1;
                    }
                }
            }
        });
    }
    async fn on_track(&self, track: Arc<dyn TrackRemote>) {
        let rec = self.rec.clone();
        tokio::spawn(async move {
            let mut asm = Assembler::default();
            while let Some(ev) = track.poll().await {
                if let TrackRemoteEvent::OnRtpPacket(p) = ev {
                    asm.push(
                        p.header.timestamp,
                        p.header.sequence_number,
                        p.header.marker,
                        &p.payload,
                        &rec,
                    );
                }
            }
        });
    }
}

/// Reassembles H.264 frames from RTP just far enough to know when every
/// packet of a frame has arrived (FU-A or single NAL).
#[derive(Default)]
struct Assembler {
    frames: HashMap<u32, FrameAsm>,
}
#[derive(Default)]
struct FrameAsm {
    index: Option<u64>,
    start: Option<u16>,
    end: Option<u16>,
    seqs: HashSet<u16>,
    bytes: usize,
    done: bool,
}
impl Assembler {
    fn push(&mut self, ts: u32, seq: u16, marker: bool, payload: &[u8], rec: &Shared) {
        let Some(&b0) = payload.first() else { return };
        let f = self.frames.entry(ts).or_default();
        if f.done {
            return;
        }
        match b0 & 0x1f {
            28 => {
                if payload.len() > 12 && payload[1] & 0x80 != 0 {
                    f.start = Some(seq);
                    f.index = workload::parse_index(&payload[1..]);
                }
            }
            1 | 5 => {
                f.start = Some(seq);
                f.index = workload::parse_index(payload);
            }
            _ => {}
        }
        if marker {
            f.end = Some(seq);
        }
        f.seqs.insert(seq);
        f.bytes += payload.len();
        if let (Some(s), Some(e), Some(idx)) = (f.start, f.end, f.index) {
            let count = e.wrapping_sub(s) as usize + 1;
            if f.seqs.len() >= count {
                f.done = true;
                rec.lock().unwrap().on_frame_received(idx, f.bytes, true);
            }
        }
        if self.frames.len() > 2000 {
            self.frames.retain(|_, f| !f.done);
        }
    }
}

fn sdp_fingerprint(sdp: &str) -> Option<Vec<u8>> {
    let line = sdp.lines().find(|l| l.starts_with("a=fingerprint:sha-256 "))?;
    let hex = line.split_whitespace().nth(1)?;
    hex.split(':').map(|b| u8::from_str_radix(b, 16).ok()).collect()
}

async fn check_fingerprint(
    pc: &Arc<dyn PeerConnection>,
    dtls: Option<Arc<dyn webrtc::peer_connection::transport::DtlsTransport>>,
) -> Result<bool> {
    let dtls = dtls.ok_or_else(|| anyhow!("no DTLS transport"))?;
    let certs = dtls.get_remote_certificates().await?;
    let leaf = certs.first().ok_or_else(|| anyhow!("no remote certificate"))?;
    let actual = Sha256::digest(leaf).to_vec();
    let remote = pc.remote_description().await.ok_or_else(|| anyhow!("no remote SDP"))?;
    let expected = sdp_fingerprint(&remote.sdp).ok_or_else(|| anyhow!("no fingerprint in SDP"))?;
    Ok(actual == expected)
}

fn media_engine() -> Result<MediaEngine> {
    let mut me = MediaEngine::default();
    me.register_default_codecs()?;
    Ok(me)
}

pub async fn run(w: Workload, net: &Netem, rec: Shared) -> Result<()> {
    let t0 = Instant::now();

    // ---- Peer A: sender (agent) with send-side congestion control.
    let mut me_a = media_engine()?;
    let target = Arc::new(AtomicU64::new((w.initial_bitrate_bps as f64).to_bits()));
    let est = ReportingEstimator {
        inner: Gcc::new(w.initial_bitrate_bps as f64, 300_000.0, w.max_bitrate_bps as f64),
        target: target.clone(),
        pacing_factor: std::env::var("WRTC_PACING").ok().and_then(|v| v.parse().ok()).unwrap_or(2.5),
    };
    let reg_a = configure_congestion_control(Registry::new(), est, CongestionFeedback::Twcc, &mut me_a)?;
    let reg_a = register_default_interceptors(reg_a, &mut me_a)?;
    let (ga_tx, mut ga_rx) = mpsc::channel(1);
    let (ca_tx, mut ca_rx) = mpsc::channel(1);
    let pc_a: Arc<dyn PeerConnection> = Arc::new(
        PeerConnectionBuilder::new()
            .with_media_engine(me_a)
            .with_interceptor_registry(reg_a)
            .with_handler(Arc::new(Handler { rec: rec.clone(), gathered: ga_tx, connected: ca_tx, is_receiver: false }))
            .with_udp_addrs(vec!["127.0.0.1:0"])
            .build()
            .await?,
    );

    // ---- Peer B: receiver (controller).
    let mut me_b = media_engine()?;
    let reg_b = register_default_interceptors(Registry::new(), &mut me_b)?;
    let (gb_tx, mut gb_rx) = mpsc::channel(1);
    let (cb_tx, mut cb_rx) = mpsc::channel(1);
    let pc_b: Arc<dyn PeerConnection> = Arc::new(
        PeerConnectionBuilder::new()
            .with_media_engine(me_b)
            .with_interceptor_registry(reg_b)
            .with_handler(Arc::new(Handler { rec: rec.clone(), gathered: gb_tx, connected: cb_tx, is_receiver: true }))
            .with_udp_addrs(vec!["127.0.0.1:0"])
            .build()
            .await?,
    );

    // Media + data channels on A.
    let codec = RTCRtpCodec {
        mime_type: MIME_TYPE_H264.to_owned(),
        clock_rate: 90_000,
        channels: 0,
        sdp_fmtp_line: H264_FMTP.to_owned(),
        rtcp_feedback: vec![],
    };
    let ssrc: u32 = rand::random();
    let track = Arc::new(TrackLocalStaticSample::new(
        Instant::now(),
        MediaStreamTrack::new(
            "rapport".into(),
            "video".into(),
            "video".into(),
            RtpCodecKind::Video,
            vec![RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters { ssrc: Some(ssrc), ..Default::default() },
                codec,
                ..Default::default()
            }],
        ),
    )?);
    let sender = pc_a.add_track(track.clone() as Arc<dyn TrackLocal>).await?;
    let control = pc_a.create_data_channel("control", None).await?;
    let input = pc_a
        .create_data_channel(
            "input",
            Some(RTCDataChannelInit { ordered: false, max_retransmits: Some(0), ..Default::default() }),
        )
        .await?;

    // Offer/answer through the emulator (non-trickle, rewrite candidates).
    let offer = pc_a.create_offer(None).await?;
    pc_a.set_local_description(offer).await?;
    ga_rx.recv().await;
    let offer = pc_a.local_description().await.context("no offer")?;
    let a_real = netem::first_host_candidate(&offer.sdp).context("A has no host candidate")?;
    let offer = RTCSessionDescription::offer(netem::rewrite_sdp(&offer.sdp, a_real, net.to_a))?;
    pc_b.set_remote_description(offer).await?;
    let answer = pc_b.create_answer(None).await?;
    pc_b.set_local_description(answer).await?;
    gb_rx.recv().await;
    let answer = pc_b.local_description().await.context("no answer")?;
    let b_real = netem::first_host_candidate(&answer.sdp).context("B has no host candidate")?;
    net.set_peers(a_real, b_real).await;
    let answer = RTCSessionDescription::answer(netem::rewrite_sdp(&answer.sdp, b_real, net.to_b))?;
    pc_a.set_remote_description(answer).await?;

    tokio::time::timeout(Duration::from_secs(20), async {
        ca_rx.recv().await;
        cb_rx.recv().await;
    })
    .await
    .context("connect timeout")?;
    rec.lock().unwrap().connect_ms = Some(t0.elapsed().as_secs_f64() * 1000.0);

    // Fingerprint check on both sides (DTLS transport via the SCTP association).
    let fa = check_fingerprint(&pc_a, pc_a.sctp().await.map(|s| s.transport())).await;
    let fb = check_fingerprint(&pc_b, pc_b.sctp().await.map(|s| s.transport())).await;
    let _ = &sender;
    {
        let mut r = rec.lock().unwrap();
        r.fingerprint_ok = [Some(fa.as_ref().is_ok_and(|v| *v)), Some(fb.as_ref().is_ok_and(|v| *v))];
        for e in [fa.err(), fb.err()].into_iter().flatten() {
            r.errors.push(format!("fingerprint: {e}"));
        }
    }

    // Wait for data channels to open.
    wait_open(&control).await;
    wait_open(&input).await;

    // Ping echo reader on A's control channel.
    let pings: Arc<std::sync::Mutex<HashMap<u64, Instant>>> = Default::default();
    {
        let control = control.clone();
        let pings = pings.clone();
        let rec = rec.clone();
        tokio::spawn(async move {
            while let Some(ev) = control.poll().await {
                if let DataChannelEvent::OnMessage(m) = ev
                    && let Some(seq) = workload::ping_seq(&m.data)
                    && let Some(t) = pings.lock().unwrap().remove(&seq)
                {
                    rec.lock().unwrap().ping_rtt_ms.push(t.elapsed().as_secs_f64() * 1000.0);
                }
            }
        });
    }

    let pt = sender
        .get_parameters()
        .await?
        .rtp_parameters
        .codecs
        .first()
        .map(|c| c.payload_type)
        .context("no negotiated codec")?;

    // Send loop.
    let frame_dur = Duration::from_secs_f64(1.0 / f64::from(w.fps));
    let mut tick = tokio::time::interval(frame_dur);
    let start = Instant::now();
    let mut index = 0u64;
    let mut next_ping = Instant::now();
    let mut ping_seq = 0u64;
    let mut next_input = Instant::now();
    while start.elapsed() < w.duration {
        tick.tick().await;
        let bwe = f64::from_bits(target.load(Ordering::Relaxed));
        let rate = ((bwe * workload::ENCODER_HEADROOM) as u64).min(w.max_bitrate_bps);
        let frame = workload::make_frame(index, index == 0, rate, w.fps);
        {
            let mut r = rec.lock().unwrap();
            r.sent_at.insert(index, Instant::now());
            r.frames_sent += 1;
            r.bytes_sent += frame.len() as u64;
            r.bwe_samples_bps.push((start.elapsed().as_secs_f64(), bwe));
        }
        track
            .sample_writer(ssrc, pt)
            .write_sample(&Sample { data: Bytes::from(frame), duration: frame_dur, ..Sample::new(Instant::now()) })
            .await?;
        index += 1;

        if Instant::now() >= next_ping {
            pings.lock().unwrap().insert(ping_seq, Instant::now());
            let _ = control.send(BytesMut::from(&workload::ping_payload(ping_seq)[..])).await;
            ping_seq += 1;
            next_ping += Duration::from_millis(100);
        }
        while Instant::now() >= next_input {
            if input.send(BytesMut::from(&[0x42u8; 24][..])).await.is_ok() {
                rec.lock().unwrap().unreliable_sent += 1;
            }
            next_input += Duration::from_millis(16);
        }
    }
    // Let in-flight data drain.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let _ = pc_a.close().await;
    let _ = pc_b.close().await;
    Ok(())
}

async fn wait_open(dc: &Arc<dyn DataChannel>) {
    for _ in 0..200 {
        if matches!(dc.ready_state().await, Ok(s) if s.to_string() == "open") {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}
