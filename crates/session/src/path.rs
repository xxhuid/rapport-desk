//! Path reports (`docs/stage2-ice-recovery-design.md` §4.3): each side
//! tells the other every few seconds which path it uses and how well it
//! works, and logs path changes and a summary once a minute.

use crate::Outgoing;
use rapport_protocol::Channel;
use rapport_protocol::v1::{ControlMessage, PathReport, PathType, control_message};
use std::time::{Duration, Instant};

/// How often each side sends a `PathReport`.
pub const PATH_REPORT_INTERVAL: Duration = Duration::from_secs(5);
/// How often the path summary is logged.
pub const PATH_SUMMARY_INTERVAL: Duration = Duration::from_secs(60);
const MAX_REGION_LEN: usize = 16;

/// A report from the peer, checked before it is used: an unknown path or a
/// region that is not a short lowercase code is dropped (not an error; the
/// session goes on). Loss beyond 100 % is clamped.
pub fn check_path_report(mut r: PathReport) -> Option<PathReport> {
    let path = PathType::try_from(r.path).ok()?;
    if path == PathType::Unspecified {
        return None;
    }
    if !region_ok(&r.relay_region) {
        return None;
    }
    r.loss_permille = r.loss_permille.min(1000);
    Some(r)
}

fn region_ok(region: &str) -> bool {
    region.len() <= MAX_REGION_LEN
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// A relay's region as the signaling server names it: it is shown and
/// logged, so anything but a short lowercase code becomes empty (unknown).
pub fn checked_region(region: String) -> String {
    if region_ok(&region) {
        region
    } else {
        String::new()
    }
}

/// How slow a path is, for showing the slower of the two sides' paths
/// (design §4.2): a relay over TLS is the slowest.
fn slowness(p: PathType) -> u8 {
    match p {
        PathType::Unspecified => 0,
        PathType::PathLan => 1,
        PathType::PathDirectV6 => 2,
        PathType::PathDirectV4 => 3,
        PathType::PathRelayUdp => 4,
        PathType::PathRelayTcp => 5,
        PathType::PathRelayTls => 6,
    }
}

/// The path to show: the slower of ours and the peer's, with the region
/// of whichever is relayed.
pub fn combined_path(ours: &PathReport, theirs: Option<&PathReport>) -> (PathType, String) {
    let a = PathType::try_from(ours.path).unwrap_or(PathType::Unspecified);
    let Some(t) = theirs else {
        return (a, ours.relay_region.clone());
    };
    let b = PathType::try_from(t.path).unwrap_or(PathType::Unspecified);
    let region = if ours.relay_region.is_empty() {
        t.relay_region.clone()
    } else {
        ours.relay_region.clone()
    };
    if slowness(b) > slowness(a) {
        (b, region)
    } else {
        (a, region)
    }
}

pub(crate) fn report_message(r: PathReport) -> Outgoing {
    Outgoing::new(
        Channel::Control,
        &ControlMessage {
            body: Some(control_message::Body::PathReport(r)),
        },
    )
}

/// When the next report is due.
#[derive(Debug)]
pub(crate) struct ReportTimer {
    next: Instant,
}

impl ReportTimer {
    pub(crate) fn new(now: Instant) -> Self {
        Self { next: now }
    }

    pub(crate) fn due(&mut self, now: Instant) -> bool {
        if now < self.next {
            return false;
        }
        self.next = now + PATH_REPORT_INTERVAL;
        true
    }
}

/// Turns the transport's running counters into the rates of the last
/// interval.
#[derive(Debug, Default)]
pub struct Rates {
    last: Option<(Instant, u64, u64, u64)>,
}

impl Rates {
    /// `bytes`: received so far; `received`, `lost`: video packets so far.
    /// Returns the receive bitrate in kbit/s and the loss in 1/1000 since
    /// the previous call (`None` on the first).
    pub fn update(
        &mut self,
        now: Instant,
        bytes: u64,
        received: u64,
        lost: u64,
    ) -> Option<(u32, u32)> {
        let prev = self.last.replace((now, bytes, received, lost));
        let (t, b, r, l) = prev?;
        let secs = now.saturating_duration_since(t).as_secs_f64();
        if secs <= 0.0 {
            return None;
        }
        let kbps = (bytes.saturating_sub(b) as f64 * 8.0 / 1000.0 / secs).round();
        let got = received.saturating_sub(r);
        let gone = lost.saturating_sub(l);
        let total = got + gone;
        let loss = (gone * 1000).checked_div(total).unwrap_or(0);
        Some((kbps.min(f64::from(u32::MAX)) as u32, loss.min(1000) as u32))
    }
}

/// A line for the log (design §4.3): no addresses, only the path kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathLogLine {
    Changed {
        from: PathType,
        to: PathType,
        region: String,
        /// Candidate types of our own side's pair, e.g. `host/prflx`.
        candidates: String,
    },
    Summary {
        path: PathType,
        region: String,
        avg_rtt_ms: Option<u32>,
        avg_loss_permille: u32,
        avg_kbps: u32,
    },
}

impl std::fmt::Display for PathLogLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Changed {
                from,
                to,
                region,
                candidates,
            } => {
                write!(f, "path {} -> {}", from.as_str_name(), to.as_str_name())?;
                if !region.is_empty() {
                    write!(f, " ({region})")?;
                }
                write!(f, ", candidates {candidates}")
            }
            Self::Summary {
                path,
                region,
                avg_rtt_ms,
                avg_loss_permille,
                avg_kbps,
            } => {
                write!(f, "path summary: {}", path.as_str_name())?;
                if !region.is_empty() {
                    write!(f, " ({region})")?;
                }
                match avg_rtt_ms {
                    Some(r) => write!(f, ", rtt {r} ms")?,
                    None => write!(f, ", rtt -")?,
                }
                write!(f, ", loss {avg_loss_permille}‰, {avg_kbps} kbit/s")
            }
        }
    }
}

/// Collects this side's reports for the log.
#[derive(Debug)]
pub struct PathLog {
    current: PathType,
    /// The latest report: path, region, round trip, loss.
    latest: String,
    since: Instant,
    rtt_sum: u64,
    rtt_n: u64,
    loss_sum: u64,
    kbps_sum: u64,
    n: u64,
}

impl PathLog {
    pub fn new(now: Instant) -> Self {
        Self {
            current: PathType::Unspecified,
            latest: "no path known".to_owned(),
            since: now,
            rtt_sum: 0,
            rtt_n: 0,
            loss_sum: 0,
            kbps_sum: 0,
            n: 0,
        }
    }

    /// The latest report, to log with an interruption.
    pub fn latest(&self) -> &str {
        &self.latest
    }

    /// One report of ours (or the combined path) and the candidate types of
    /// our pair; lines to log, if any.
    pub fn record(&mut self, now: Instant, r: &PathReport, candidates: &str) -> Vec<PathLogLine> {
        let mut out = Vec::new();
        let path = PathType::try_from(r.path).unwrap_or(PathType::Unspecified);
        if path != self.current {
            out.push(PathLogLine::Changed {
                from: self.current,
                to: path,
                region: r.relay_region.clone(),
                candidates: candidates.to_owned(),
            });
            self.current = path;
        }
        let region = match r.relay_region.as_str() {
            "" => String::new(),
            region => format!(" ({region})"),
        };
        self.latest = format!(
            "{}{region}, rtt {} ms, loss {}‰",
            path.as_str_name(),
            r.rtt_ms,
            r.loss_permille
        );
        if r.rtt_ms > 0 {
            self.rtt_sum += u64::from(r.rtt_ms);
            self.rtt_n += 1;
        }
        self.loss_sum += u64::from(r.loss_permille);
        self.kbps_sum += u64::from(r.bitrate_kbps);
        self.n += 1;
        if now.saturating_duration_since(self.since) >= PATH_SUMMARY_INTERVAL && self.n > 0 {
            let avg = |s: u64, n: u64| u32::try_from(s / n.max(1)).unwrap_or(u32::MAX);
            out.push(PathLogLine::Summary {
                path,
                region: r.relay_region.clone(),
                avg_rtt_ms: (self.rtt_n > 0).then(|| avg(self.rtt_sum, self.rtt_n)),
                avg_loss_permille: avg(self.loss_sum, self.n),
                avg_kbps: avg(self.kbps_sum, self.n),
            });
            self.since = now;
            (
                self.rtt_sum,
                self.rtt_n,
                self.loss_sum,
                self.kbps_sum,
                self.n,
            ) = (0, 0, 0, 0, 0);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(path: PathType, region: &str) -> PathReport {
        PathReport {
            path: path as i32,
            relay_region: region.into(),
            rtt_ms: 40,
            loss_permille: 5,
            bitrate_kbps: 4000,
        }
    }

    #[test]
    fn reports_from_the_peer_are_checked() {
        assert!(check_path_report(report(PathType::PathRelayTls, "usw")).is_some());
        assert!(check_path_report(report(PathType::PathLan, "")).is_some());
        assert!(check_path_report(report(PathType::Unspecified, "")).is_none());
        let mut unknown = report(PathType::PathLan, "");
        unknown.path = 99;
        assert!(check_path_report(unknown).is_none());
        for bad in [
            "USW",
            "us-west",
            "usw ",
            "abcdefghijklmnopq",
            "区域",
            "a\nb",
        ] {
            assert!(
                check_path_report(report(PathType::PathRelayUdp, bad)).is_none(),
                "{bad:?}"
            );
        }
        assert!(check_path_report(report(PathType::PathRelayUdp, "abcdefghijklmnop")).is_some());
        let mut lossy = report(PathType::PathDirectV4, "");
        lossy.loss_permille = 5000;
        assert_eq!(
            check_path_report(lossy).map(|r| r.loss_permille),
            Some(1000)
        );
    }

    #[test]
    fn the_slower_path_is_shown() {
        let ours = report(PathType::PathDirectV4, "");
        assert_eq!(
            combined_path(&ours, None),
            (PathType::PathDirectV4, String::new())
        );
        let theirs = report(PathType::PathRelayTls, "usw");
        assert_eq!(
            combined_path(&ours, Some(&theirs)),
            (PathType::PathRelayTls, "usw".into())
        );
        let relayed = report(PathType::PathRelayUdp, "usw");
        let lan = report(PathType::PathLan, "");
        assert_eq!(
            combined_path(&relayed, Some(&lan)),
            (PathType::PathRelayUdp, "usw".into())
        );
    }

    #[test]
    fn rates_over_the_interval() {
        let t0 = Instant::now();
        let mut r = Rates::default();
        assert_eq!(r.update(t0, 1_000, 100, 0), None);
        // 500 kB in 1 s = 4000 kbit/s; 10 lost of 1000.
        assert_eq!(
            r.update(t0 + Duration::from_secs(1), 501_000, 1090, 10),
            Some((4000, 10))
        );
        // Nothing new: zero rate, no loss.
        assert_eq!(
            r.update(t0 + Duration::from_secs(2), 501_000, 1090, 10),
            Some((0, 0))
        );
        // Counters that go backwards (a new stream) do not underflow.
        assert_eq!(r.update(t0 + Duration::from_secs(3), 0, 0, 0), Some((0, 0)));
    }

    #[test]
    fn the_log_has_changes_and_a_summary_a_minute() {
        let t0 = Instant::now();
        let mut log = PathLog::new(t0);
        let lines = log.record(t0, &report(PathType::PathDirectV4, ""), "host/srflx");
        assert_eq!(
            lines[0].to_string(),
            "path PATH_TYPE_UNSPECIFIED -> PATH_DIRECT_V4, candidates host/srflx"
        );
        assert_eq!(
            lines,
            vec![PathLogLine::Changed {
                from: PathType::Unspecified,
                to: PathType::PathDirectV4,
                region: String::new(),
                candidates: "host/srflx".to_owned(),
            }]
        );
        assert!(
            log.record(
                t0 + Duration::from_secs(5),
                &report(PathType::PathDirectV4, ""),
                "host/prflx",
            )
            .is_empty()
        );
        let lines = log.record(
            t0 + Duration::from_secs(10),
            &report(PathType::PathRelayTls, "usw"),
            "relay/srflx",
        );
        assert_eq!(
            lines[0].to_string(),
            "path PATH_DIRECT_V4 -> PATH_RELAY_TLS (usw), candidates relay/srflx"
        );
        let lines = log.record(
            t0 + Duration::from_secs(60),
            &report(PathType::PathRelayTls, "usw"),
            "relay/srflx",
        );
        assert_eq!(
            lines,
            vec![PathLogLine::Summary {
                path: PathType::PathRelayTls,
                region: "usw".into(),
                avg_rtt_ms: Some(40),
                avg_loss_permille: 5,
                avg_kbps: 4000,
            }]
        );
        assert_eq!(
            lines[0].to_string(),
            "path summary: PATH_RELAY_TLS (usw), rtt 40 ms, loss 5‰, 4000 kbit/s"
        );
    }

    #[test]
    fn the_timer_fires_every_interval() {
        let t0 = Instant::now();
        let mut t = ReportTimer::new(t0);
        assert!(t.due(t0));
        assert!(!t.due(t0 + Duration::from_secs(4)));
        assert!(t.due(t0 + PATH_REPORT_INTERVAL));
    }
}
