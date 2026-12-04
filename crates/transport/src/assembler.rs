//! Reassembles H.264 access units from RTP packets (controller side).
//!
//! Replaces webrtc-rs's `SampleBuilder`, which has two properties that are
//! fatal for screen video:
//! * it holds at most `max_late` packets, and a frame larger than that (a
//!   1080p keyframe is easily 100+ packets) loses its first packets even
//!   without any network loss, so keyframes never arrive;
//! * after a loss it emits whatever partial frame follows, and the decoder
//!   turns that into lasting macroblock garbage.
//!
//! This assembler only emits complete frames: every packet from the frame's
//! first sequence number up to its marker bit. A missing packet is waited for
//! (NACK retransmission) up to `max_wait`; after that the frame is declared
//! lost, and everything is dropped until the next frame that contains an IDR
//! slice, because later frames reference the lost one. The caller asks for
//! that keyframe (PLI).

use bytes::Bytes;
use rtc::rtp::codec::h264::H264Packet;
use rtc::rtp::packetizer::Depacketizer;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Packets held before the oldest are given up regardless of `max_wait`
/// (about 0.2 s at 100 Mbit/s).
const MAX_PACKETS: usize = 2048;

struct Pkt {
    ts: u32,
    marker: bool,
    payload: Bytes,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Output {
    Frame {
        /// Annex-B access unit.
        data: Vec<u8>,
        rtp_timestamp: u32,
    },
    /// Packets were lost for good; frames are dropped until an IDR arrives.
    Loss,
}

pub(crate) struct Assembler {
    /// Keyed by extended (unwrapped) sequence number.
    packets: BTreeMap<u64, Pkt>,
    highest: Option<u64>,
    /// Extended sequence number where the next frame starts, when known.
    next: Option<u64>,
    /// Since when the frame at `next` has been blocked by a missing packet.
    blocked_since: Option<Instant>,
    /// When the last useful packet arrived.
    last_arrival: Option<Instant>,
    /// After a loss: since when no frame boundary has been found, and the
    /// timestamp of the frame that was given up.
    unsynced_since: Option<Instant>,
    broken_ts: Option<u32>,
    need_keyframe: bool,
    max_wait: Duration,
}

enum Attempt {
    Complete {
        end: u64,
    },
    /// `started`: the frame's first packet is here. `gap`: a packet is
    /// missing while later ones have arrived.
    Incomplete {
        started: bool,
        gap: bool,
    },
}

impl Assembler {
    pub(crate) fn new(max_wait: Duration) -> Self {
        Self {
            packets: BTreeMap::new(),
            highest: None,
            next: None,
            blocked_since: None,
            last_arrival: None,
            unsynced_since: None,
            broken_ts: None,
            // The decoder cannot start without one.
            need_keyframe: true,
            max_wait,
        }
    }

    /// True until an IDR frame has been delivered after the start or a loss.
    pub(crate) fn needs_keyframe(&self) -> bool {
        self.need_keyframe
    }

    fn extend(&mut self, seq: u16) -> u64 {
        match self.highest {
            // Start well above zero so earlier (reordered) packets fit.
            None => {
                let ext = (1u64 << 32) + u64::from(seq);
                self.highest = Some(ext);
                ext
            }
            Some(h) => {
                let diff = i64::from(seq.wrapping_sub(h as u16) as i16);
                let ext = (h as i64 + diff) as u64;
                if ext > h {
                    self.highest = Some(ext);
                }
                ext
            }
        }
    }

    pub(crate) fn push(
        &mut self,
        now: Instant,
        seq: u16,
        ts: u32,
        marker: bool,
        payload: Bytes,
    ) -> Vec<Output> {
        let first = self.highest.is_none();
        let ext = self.extend(seq);
        if self.next.is_some_and(|n| ext < n) {
            // Too late (frame already emitted or given up) or a duplicate.
            return self.poll(now);
        }
        self.last_arrival = Some(now);
        if first && is_frame_start(&payload) {
            self.next = Some(ext);
        }
        self.packets.insert(
            ext,
            Pkt {
                ts,
                marker,
                payload,
            },
        );
        self.poll(now)
    }

    /// Emits what is complete and declares losses that waited too long.
    /// Also call it periodically so a loss is noticed without new packets.
    pub(crate) fn poll(&mut self, now: Instant) -> Vec<Output> {
        let mut out = Vec::new();
        loop {
            let Some(start) = self.next else {
                if self.resync(now) {
                    continue;
                }
                self.trim();
                break;
            };
            match self.attempt(start) {
                Attempt::Complete { end } => {
                    self.blocked_since = None;
                    self.next = Some(end + 1);
                    let pkts: Vec<Pkt> = (start..=end)
                        .filter_map(|s| self.packets.remove(&s))
                        .collect();
                    let Some(rtp_timestamp) = pkts.first().map(|p| p.ts) else {
                        continue;
                    };
                    match depacketize(&pkts) {
                        Some(data) => {
                            if has_idr(&data) {
                                self.need_keyframe = false;
                            }
                            if !self.need_keyframe {
                                out.push(Output::Frame {
                                    data,
                                    rtp_timestamp,
                                });
                            }
                        }
                        None => self.lose(&mut out),
                    }
                }
                Attempt::Incomplete { started, gap } => {
                    let expired = if gap {
                        // Waiting for a NACK retransmission.
                        let since = *self.blocked_since.get_or_insert(now);
                        now.duration_since(since) >= self.max_wait
                    } else {
                        // The frame's tail (with the marker bit) is missing and
                        // nothing followed, e.g. on a static screen.
                        started
                            && self
                                .last_arrival
                                .is_some_and(|t| now.duration_since(t) >= self.max_wait)
                    };
                    if expired || self.packets.len() > MAX_PACKETS {
                        self.blocked_since = None;
                        self.unsynced_since = Some(now);
                        self.broken_ts = self.packets.get(&start).map(|p| p.ts);
                        // Drop the broken frame's packets; resync later.
                        self.packets.retain(|&s, _| s > start);
                        self.next = None;
                        self.lose(&mut out);
                        continue;
                    }
                    break;
                }
            }
        }
        out
    }

    fn lose(&mut self, out: &mut Vec<Output>) {
        self.need_keyframe = true;
        if !out.contains(&Output::Loss) {
            out.push(Output::Loss);
        }
    }

    fn attempt(&self, start: u64) -> Attempt {
        let mut ts0 = None;
        let mut s = start;
        loop {
            let Some(p) = self.packets.get(&s) else {
                let gap = self.packets.range(s..).next().is_some();
                return Attempt::Incomplete {
                    started: s > start,
                    gap,
                };
            };
            match ts0 {
                None => ts0 = Some(p.ts),
                // The marker packet was skipped by the sender: the frame ends
                // where the timestamp changes.
                Some(t) if t != p.ts => return Attempt::Complete { end: s - 1 },
                Some(_) => {}
            }
            if p.marker {
                return Attempt::Complete { end: s };
            }
            s += 1;
        }
    }

    /// After a loss: finds the first buffered packet that certainly starts a
    /// frame (its predecessor ended a frame) and drops everything before it.
    /// If the predecessor itself is missing (e.g. the lost packet was the
    /// last one of the broken frame and a keyframe followed directly), a
    /// packet of a newer timestamp is accepted once a retransmission of the
    /// predecessor had `max_wait` to arrive.
    fn resync(&mut self, now: Instant) -> bool {
        let patient = self
            .unsynced_since
            .is_some_and(|t| now.duration_since(t) >= self.max_wait);
        let mut prev: Option<(u64, &Pkt)> = None;
        let mut found = None;
        for (&s, p) in &self.packets {
            if !is_frame_start(&p.payload) {
                prev = Some((s, p));
                continue;
            }
            let boundary = match prev {
                Some((ps, pp)) if ps + 1 == s => pp.marker || pp.ts != p.ts,
                Some((_, pp)) => patient && pp.ts != p.ts && self.broken_ts != Some(p.ts),
                None => patient && self.broken_ts.is_some_and(|b| b != p.ts),
            };
            if boundary {
                found = Some(s);
                break;
            }
            prev = Some((s, p));
        }
        let Some(start) = found else { return false };
        self.packets.retain(|&s, _| s >= start);
        self.next = Some(start);
        self.unsynced_since = None;
        true
    }

    /// Bounds memory while no frame boundary has been found.
    fn trim(&mut self) {
        while self.packets.len() > MAX_PACKETS {
            self.packets.pop_first();
        }
    }
}

fn is_frame_start(payload: &Bytes) -> bool {
    H264Packet::default().is_partition_head(payload)
}

fn depacketize(pkts: &[Pkt]) -> Option<Vec<u8>> {
    if !pkts.first().is_some_and(|p| is_frame_start(&p.payload)) {
        return None;
    }
    let mut d = H264Packet::default();
    let mut data = Vec::new();
    for p in pkts {
        data.extend_from_slice(&d.depacketize(&p.payload).ok()?);
    }
    (!data.is_empty()).then_some(data)
}

/// True if the Annex-B access unit contains an IDR slice (NAL type 5).
pub(crate) fn has_idr(au: &[u8]) -> bool {
    au.windows(4)
        .any(|w| w[0] == 0 && w[1] == 0 && w[2] == 1 && w[3] & 0x1f == 5)
}

#[cfg(test)]
mod tests {
    use super::*;

    const WAIT: Duration = Duration::from_millis(100);

    /// Single NAL unit packet: header byte + payload.
    fn nal(nal_type: u8, fill: u8) -> Bytes {
        Bytes::from(vec![0x60 | nal_type, fill, fill])
    }

    /// FU-A fragments of one NAL unit of `nal_type`, `n` packets.
    fn fua(nal_type: u8, n: usize) -> Vec<Bytes> {
        (0..n)
            .map(|i| {
                let mut h = nal_type;
                if i == 0 {
                    h |= 0x80;
                }
                if i == n - 1 {
                    h |= 0x40;
                }
                Bytes::from(vec![0x7c, h, i as u8, 0xAA])
            })
            .collect()
    }

    /// Packets of one frame: (payload, marker).
    fn keyframe(n: usize) -> Vec<(Bytes, bool)> {
        let mut v = vec![(nal(7, 1), false), (nal(8, 2), false)];
        let frags = fua(5, n);
        let last = frags.len() - 1;
        v.extend(frags.into_iter().enumerate().map(|(i, b)| (b, i == last)));
        v
    }

    fn delta(n: usize) -> Vec<(Bytes, bool)> {
        let frags = fua(1, n);
        let last = frags.len() - 1;
        frags
            .into_iter()
            .enumerate()
            .map(|(i, b)| (b, i == last))
            .collect()
    }

    struct Feed {
        a: Assembler,
        seq: u16,
        ts: u32,
        now: Instant,
    }

    impl Feed {
        fn new(seq: u16) -> Self {
            Self {
                a: Assembler::new(WAIT),
                seq,
                ts: 1000,
                now: Instant::now(),
            }
        }

        /// Pushes a frame, skipping packet indices in `drop`.
        fn frame(&mut self, pkts: Vec<(Bytes, bool)>, drop: &[usize]) -> Vec<Output> {
            let mut out = Vec::new();
            for (i, (p, m)) in pkts.into_iter().enumerate() {
                let seq = self.seq;
                self.seq = self.seq.wrapping_add(1);
                if !drop.contains(&i) {
                    out.extend(self.a.push(self.now, seq, self.ts, m, p));
                }
            }
            self.ts += 3000;
            out
        }
    }

    fn frames(out: &[Output]) -> usize {
        out.iter()
            .filter(|o| matches!(o, Output::Frame { .. }))
            .count()
    }

    #[test]
    fn large_keyframe_is_delivered_whole() {
        // 500 packets: far beyond SampleBuilder's 64-packet window.
        let mut f = Feed::new(100);
        let out = f.frame(keyframe(500), &[]);
        assert_eq!(out.len(), 1);
        let Output::Frame {
            data,
            rtp_timestamp,
        } = &out[0]
        else {
            panic!("expected a frame");
        };
        assert_eq!(*rtp_timestamp, 1000);
        assert!(has_idr(data));
        // SPS + PPS + one reassembled IDR NAL, each with a start code.
        assert_eq!(data.windows(4).filter(|w| w == &[0, 0, 0, 1]).count(), 3);
        assert!(!f.a.needs_keyframe());
        assert_eq!(frames(&f.frame(delta(3), &[])), 1);
    }

    #[test]
    fn waits_for_a_retransmitted_packet() {
        let mut f = Feed::new(0);
        assert_eq!(frames(&f.frame(keyframe(4), &[])), 1);
        let start = f.seq;
        // Packet 1 of the next frame is lost at first...
        let out = f.frame(delta(4), &[1]);
        assert!(out.is_empty());
        // ...and arrives as a NACK retransmission before the deadline.
        f.now += WAIT / 2;
        let out =
            f.a.push(f.now, start + 1, 1000 + 3000, false, fua(1, 4)[1].clone());
        assert_eq!(frames(&out), 1);
        assert!(!out.contains(&Output::Loss));
    }

    #[test]
    fn reordered_packets_are_fine() {
        let mut f = Feed::new(65530); // also crosses the u16 wrap
        assert_eq!(frames(&f.frame(keyframe(3), &[])), 1);
        let s = f.seq;
        let p = delta(3);
        let mut out =
            f.a.push(f.now, s.wrapping_add(2), f.ts, true, p[2].0.clone());
        out.extend(f.a.push(f.now, s, f.ts, false, p[0].0.clone()));
        assert!(out.is_empty());
        out.extend(f.a.push(f.now, s.wrapping_add(1), f.ts, false, p[1].0.clone()));
        assert_eq!(frames(&out), 1);
    }

    #[test]
    fn loss_drops_frames_until_the_next_idr() {
        let mut f = Feed::new(7);
        assert_eq!(frames(&f.frame(keyframe(4), &[])), 1);
        assert!(f.frame(delta(5), &[2]).is_empty());
        // Following delta frames are held behind the gap...
        assert!(f.frame(delta(2), &[]).is_empty());
        // ...until the deadline: loss, and those deltas are not shown.
        f.now += WAIT;
        let out = f.a.poll(f.now);
        assert_eq!(out, vec![Output::Loss]);
        assert!(f.a.needs_keyframe());
        assert!(f.frame(delta(2), &[]).is_empty());
        let out = f.frame(keyframe(6), &[]);
        assert_eq!(frames(&out), 1);
        assert!(!f.a.needs_keyframe());
    }

    #[test]
    fn lost_marker_packet_is_detected() {
        let mut f = Feed::new(0);
        assert_eq!(frames(&f.frame(keyframe(2), &[])), 1);
        // The last packet (with the marker bit) of this frame is lost.
        assert!(f.frame(delta(3), &[2]).is_empty());
        f.now += WAIT;
        assert_eq!(f.a.poll(f.now), vec![Output::Loss]);
        // The keyframe directly follows the lost marker packet, so nothing
        // proves where it starts: it is accepted after one more wait, giving
        // a retransmission of the missing packet the chance to arrive.
        assert!(f.frame(keyframe(3), &[]).is_empty());
        f.now += WAIT;
        assert_eq!(frames(&f.a.poll(f.now)), 1);
        assert!(!f.a.needs_keyframe());
    }

    #[test]
    fn late_retransmission_of_a_marker_packet_resyncs_at_once() {
        let mut f = Feed::new(0);
        assert_eq!(frames(&f.frame(keyframe(2), &[])), 1);
        let marker_seq = f.seq + 2;
        let ts = f.ts;
        assert!(f.frame(delta(3), &[2]).is_empty());
        f.now += WAIT;
        assert_eq!(f.a.poll(f.now), vec![Output::Loss]);
        assert!(f.frame(keyframe(3), &[]).is_empty());
        // The retransmission arrives after the frame was given up: it still
        // marks where the keyframe starts.
        let out = f.a.push(f.now, marker_seq, ts, true, fua(1, 3)[2].clone());
        assert_eq!(frames(&out), 1);
    }

    #[test]
    fn starts_only_with_a_keyframe() {
        // Joining mid-stream: first packet is the middle of a frame.
        let mut f = Feed::new(50);
        assert!(f.frame(delta(4), &[0]).is_empty());
        assert!(f.frame(delta(2), &[]).is_empty());
        assert!(f.a.needs_keyframe());
        assert_eq!(frames(&f.frame(keyframe(3), &[])), 1);
    }

    #[test]
    fn late_duplicates_are_ignored() {
        let mut f = Feed::new(10);
        assert_eq!(frames(&f.frame(keyframe(2), &[])), 1);
        assert!(f.a.push(f.now, 10, 1000, false, nal(7, 1)).is_empty());
        assert_eq!(frames(&f.frame(delta(2), &[])), 1);
    }

    #[test]
    fn memory_is_bounded() {
        let mut f = Feed::new(0);
        // A gap that never fills while far more than MAX_PACKETS arrive.
        let out = f.frame(delta(MAX_PACKETS + 100), &[0]);
        assert!(f.a.packets.len() <= MAX_PACKETS + 1);
        assert!(frames(&out) == 0);
    }

    #[test]
    fn finds_idr() {
        assert!(has_idr(&[0, 0, 0, 1, 0x67, 0, 0, 1, 0x65, 9]));
        assert!(!has_idr(&[0, 0, 1, 0x41, 0x65]));
    }
}
