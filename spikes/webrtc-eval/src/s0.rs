//! str0m (0.26) prototype: same roles and workload as `wrtc.rs`.
//!
//! str0m is Sans-I/O: we own the sockets, the clock and the loop. Each peer
//! runs in its own blocking thread with a UDP socket on 127.0.0.1.

use crate::netem::{self, Netem};
use crate::workload::{self, Shared, Workload};
use anyhow::{Context, Result, anyhow};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};
use str0m::bwe::{Bitrate, BweKind};
use str0m::change::{SdpAnswer, SdpOffer};
use str0m::channel::{ChannelConfig, ChannelId, Reliability};
use str0m::media::{Direction, Frequency, MediaKind, MediaTime, Mid};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, Input, Output, Rtc};

fn sdp_fingerprint(sdp: &str) -> Option<Vec<u8>> {
    let line = sdp.lines().find(|l| l.starts_with("a=fingerprint:sha-256 "))?;
    let hex = line.split_whitespace().nth(1)?;
    hex.split(':').map(|b| u8::from_str_radix(b, 16).ok()).collect()
}

pub async fn run(w: Workload, net: &Netem, rec: Shared) -> Result<()> {
    let t0 = Instant::now();
    let sock_a = UdpSocket::bind("127.0.0.1:0")?;
    let sock_b = UdpSocket::bind("127.0.0.1:0")?;
    let a_addr = sock_a.local_addr()?;
    let b_addr = sock_b.local_addr()?;

    let mut rtc_a = Rtc::builder()
        .clear_codecs()
        .enable_h264(true)
        .enable_bwe(Some(Bitrate::bps(w.initial_bitrate_bps)))
        .build(Instant::now());
    let mut rtc_b = Rtc::builder().clear_codecs().enable_h264(true).build(Instant::now());
    rtc_a.add_local_candidate(Candidate::host(a_addr, "udp")?);
    rtc_b.add_local_candidate(Candidate::host(b_addr, "udp")?);

    // A offers video (send only) and two channels.
    let mut change = rtc_a.sdp_api();
    let mid = change.add_media(MediaKind::Video, Direction::SendOnly, None, None, None);
    let control = change.add_channel_with_config(ChannelConfig { label: "control".into(), ..Default::default() });
    let input = change.add_channel_with_config(ChannelConfig {
        label: "input".into(),
        ordered: false,
        reliability: Reliability::MaxRetransmits { retransmits: 0 },
        ..Default::default()
    });
    let (offer, pending) = change.apply().context("no changes")?;
    let offer_sdp = netem::rewrite_sdp(&offer.to_sdp_string(), a_addr, net.to_a);
    let answer = rtc_b.sdp_api().accept_offer(SdpOffer::from_sdp_string(&offer_sdp)?)?;
    let answer_sdp = netem::rewrite_sdp(&answer.to_sdp_string(), b_addr, net.to_b);
    rtc_a.sdp_api().accept_answer(pending, SdpAnswer::from_sdp_string(&answer_sdp)?)?;
    net.set_peers(a_addr, b_addr).await;

    let deadline_sender = Instant::now() + w.duration + Duration::from_secs(4);
    let deadline_recv = deadline_sender + Duration::from_millis(1500);
    let fp_a = sdp_fingerprint(&answer_sdp);
    let fp_b = sdp_fingerprint(&offer_sdp);

    let rec_a = rec.clone();
    let ha = tokio::task::spawn_blocking(move || {
        sender_loop(rtc_a, sock_a, a_addr, mid, control, input, w, rec_a, t0, fp_a, deadline_sender)
    });
    let rec_b = rec.clone();
    let hb = tokio::task::spawn_blocking(move || receiver_loop(rtc_b, sock_b, b_addr, rec_b, fp_b, deadline_recv));
    let (ra, rb) = (ha.await?, hb.await?);
    ra.and(rb)
}

/// Drains `poll_output` until `Timeout`, sending transmits and returning events.
fn drain(rtc: &mut Rtc, sock: &UdpSocket, events: &mut Vec<Event>) -> Result<Instant> {
    loop {
        match rtc.poll_output()? {
            Output::Timeout(t) => return Ok(t),
            Output::Transmit(t) => {
                let _ = sock.send_to(&t.contents, t.destination);
            }
            Output::Event(e) => events.push(e),
        }
    }
}

/// Waits for one packet or until `until`, then feeds exactly one input.
fn wait_and_feed(rtc: &mut Rtc, sock: &UdpSocket, local: SocketAddr, until: Instant, buf: &mut [u8]) -> Result<()> {
    // A deadline that has already passed must be served immediately: blocking
    // on the socket here would cap the pacer at one packet per read timeout.
    let now = Instant::now();
    let (blocking, wait) = if until <= now {
        (false, None)
    } else {
        (true, Some(until.saturating_duration_since(now).max(Duration::from_millis(1))))
    };
    sock.set_nonblocking(!blocking)?;
    if blocking {
        sock.set_read_timeout(wait)?;
    }
    let input = match sock.recv_from(buf) {
        Ok((n, source)) => Input::Receive(
            Instant::now(),
            Receive {
                proto: Protocol::Udp,
                source,
                destination: local,
                contents: buf[..n].try_into()?,
            },
        ),
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Input::Timeout(Instant::now()),
        Err(e) => return Err(e.into()),
    };
    rtc.handle_input(input)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn sender_loop(
    mut rtc: Rtc,
    sock: UdpSocket,
    local: SocketAddr,
    mid: Mid,
    control: ChannelId,
    input: ChannelId,
    w: Workload,
    rec: Shared,
    t0: Instant,
    expected_fp: Option<Vec<u8>>,
    deadline: Instant,
) -> Result<()> {
    let mut buf = vec![0u8; 2048];
    let mut events = Vec::new();
    let frame_dur = Duration::from_secs_f64(1.0 / f64::from(w.fps));
    let mut connected = false;
    let mut open = (false, false);
    let mut start: Option<Instant> = None;
    let mut next_frame = Instant::now();
    let mut next_ping = Instant::now();
    let mut next_input = Instant::now();
    let mut index = 0u64;
    let mut ping_seq = 0u64;
    let mut pings: HashMap<u64, Instant> = HashMap::new();
    let mut bwe = w.initial_bitrate_bps as f64;
    let mut want_keyframe = true;

    while Instant::now() < deadline {
        let timeout = drain(&mut rtc, &sock, &mut events)?;
        for e in events.drain(..) {
            match e {
                Event::Connected => {
                    connected = true;
                    let mut r = rec.lock().unwrap();
                    r.connect_ms = Some(t0.elapsed().as_secs_f64() * 1000.0);
                    let actual = rtc.direct_api().remote_dtls_fingerprint().map(|f| f.bytes.clone());
                    r.fingerprint_ok[0] = Some(actual.is_some() && actual == expected_fp);
                    rtc.bwe().set_bitrate(Bitrate::kbps(300), Bitrate::bps(w.max_bitrate_bps));
                }
                Event::ChannelOpen(id, _) => {
                    if id == control {
                        open.0 = true;
                    } else if id == input {
                        open.1 = true;
                    }
                }
                Event::ChannelData(d) if d.id == control => {
                    if let Some(seq) = workload::ping_seq(&d.data)
                        && let Some(t) = pings.remove(&seq)
                    {
                        rec.lock().unwrap().ping_rtt_ms.push(t.elapsed().as_secs_f64() * 1000.0);
                    }
                }
                Event::EgressBitrateEstimate(BweKind::Twcc { estimate, .. }) => bwe = estimate.as_f64(),
                Event::KeyframeRequest(_) => {
                    want_keyframe = true;
                    rec.lock().unwrap().keyframe_requests += 1;
                }
                _ => {}
            }
        }

        let now = Instant::now();
        let sending = connected && open.0 && open.1;
        if sending && start.is_none() {
            start = Some(now);
            next_frame = now;
            next_ping = now;
            next_input = now;
        }
        let in_window = start.is_some_and(|s| now - s < w.duration);

        // At most one mutation per iteration, then drain again.
        if in_window && now >= next_frame {
            let rate = ((bwe * workload::ENCODER_HEADROOM) as u64).min(w.max_bitrate_bps);
            let frame = workload::make_frame(index, want_keyframe, rate, w.fps);
            want_keyframe = false;
            {
                let mut r = rec.lock().unwrap();
                r.sent_at.insert(index, now);
                r.frames_sent += 1;
                r.bytes_sent += frame.len() as u64;
                r.bwe_samples_bps.push(((now - start.unwrap_or(now)).as_secs_f64(), bwe));
            }
            let writer = rtc.writer(mid).ok_or_else(|| anyhow!("no writer"))?;
            let pt = writer.payload_params().next().ok_or_else(|| anyhow!("no pt"))?.pt();
            let rtp_ts = (index as f64 * 90_000.0 / f64::from(w.fps)) as u64;
            writer.write(pt, now, MediaTime::new(rtp_ts, Frequency::NINETY_KHZ), frame)?;
            index += 1;
            next_frame += frame_dur;
            continue;
        }
        if in_window && now >= next_ping {
            if let Some(mut ch) = rtc.channel(control) {
                pings.insert(ping_seq, now);
                ch.write(true, &workload::ping_payload(ping_seq))?;
                ping_seq += 1;
            }
            next_ping += Duration::from_millis(100);
            continue;
        }
        if in_window && now >= next_input {
            if let Some(mut ch) = rtc.channel(input)
                && ch.write(true, &[0x42; 24])?
            {
                rec.lock().unwrap().unreliable_sent += 1;
            }
            next_input += Duration::from_millis(16);
            continue;
        }

        let mut until = timeout.min(deadline);
        if in_window {
            until = until.min(next_frame).min(next_ping).min(next_input);
        }
        wait_and_feed(&mut rtc, &sock, local, until, &mut buf)?;
    }
    Ok(())
}

fn receiver_loop(
    mut rtc: Rtc,
    sock: UdpSocket,
    local: SocketAddr,
    rec: Shared,
    expected_fp: Option<Vec<u8>>,
    deadline: Instant,
) -> Result<()> {
    let mut buf = vec![0u8; 2048];
    let mut events = Vec::new();
    let mut control: Option<ChannelId> = None;
    let mut echo: Vec<Vec<u8>> = Vec::new();
    while Instant::now() < deadline {
        let timeout = drain(&mut rtc, &sock, &mut events)?;
        for e in events.drain(..) {
            match e {
                Event::Connected => {
                    let actual = rtc.direct_api().remote_dtls_fingerprint().map(|f| f.bytes.clone());
                    rec.lock().unwrap().fingerprint_ok[1] = Some(actual.is_some() && actual == expected_fp);
                }
                Event::ChannelOpen(id, label) if label == "control" => control = Some(id),
                Event::ChannelData(d) => {
                    if Some(d.id) == control {
                        echo.push(d.data);
                    } else {
                        rec.lock().unwrap().unreliable_received += 1;
                    }
                }
                Event::MediaData(m) => {
                    let idx = workload::parse_index(workload::first_nal(&m.data));
                    if let Some(idx) = idx {
                        rec.lock().unwrap().on_frame_received(idx, m.data.len(), m.contiguous);
                    }
                }
                _ => {}
            }
        }
        // One echo per iteration (one mutation, then drain).
        if let (Some(id), Some(data)) = (control, echo.pop())
            && let Some(mut ch) = rtc.channel(id)
        {
            ch.write(true, &data)?;
            continue;
        }
        wait_and_feed(&mut rtc, &sock, local, timeout.min(deadline), &mut buf)?;
    }
    Ok(())
}
