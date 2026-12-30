//! Which path a connection uses (`docs/stage2-ice-recovery-design.md` §4.2)
//! and where its relay candidates come from.

use crate::RelayTransport;
use crate::bitrate::PacketTimes;
use rapport_protocol::v1::PathType;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

/// The current path, for the status bar and `PathReport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathInfo {
    pub path: PathType,
    /// How our own side reaches its relay; `None` when we are not relayed
    /// (the peer may be: then `path` is `PATH_RELAY_UDP` and the peer's own
    /// report says more).
    pub relay: Option<RelayTransport>,
    /// `TurnServer.region` of our relay, empty when unknown or not relayed.
    pub relay_region: String,
    /// ICE round-trip time of the selected pair.
    pub rtt_ms: Option<u32>,
    /// Types of the selected candidates for the log, ours first, e.g.
    /// `host/prflx`; no addresses.
    pub candidates: String,
}

/// What arrived on the path in use, to tell a broken path from a blocked
/// channel (recovery design §13.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Traffic {
    /// Packets other than STUN (so no connectivity checks) from the
    /// selected remote address, once ICE authenticated it. Counted before
    /// decryption: whoever can send from that address can raise it.
    pub bytes: u64,
    /// Answers to our ICE connectivity checks, which go out every 2 s:
    /// both directions work.
    pub checks: u64,
}

/// Counters for `PathReport` (§4.3); the caller turns them into rates.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LinkStats {
    pub path: Option<PathInfo>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    /// Controller: video packets received and lost so far.
    pub video_packets_received: u64,
    pub video_packets_lost: u64,
    /// Agent: the loss the controller reported in its latest receiver
    /// report, in 1/1000.
    pub remote_loss_permille: Option<u32>,
    /// Agent: how long video packets take, once some were reported.
    pub packet_times: Option<PacketTimes>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Host,
    ServerReflexive,
    PeerReflexive,
    Relay,
}

impl Kind {
    /// As in an SDP candidate line.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::ServerReflexive => "srflx",
            Self::PeerReflexive => "prflx",
            Self::Relay => "relay",
        }
    }
}

/// One side of the selected candidate pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Cand {
    pub kind: Kind,
    /// Where packets really go: the peer's address, or our own socket's
    /// (of a reflexive candidate its base, not the router's address).
    pub ip: Option<IpAddr>,
    /// Our own relay candidates only: how we reach the relay.
    pub relay: Option<RelayTransport>,
}

/// The table of design §4.2, in order.
pub(crate) fn classify(local: &Cand, remote: &Cand) -> PathType {
    match local.relay {
        Some(RelayTransport::Tls) => return PathType::PathRelayTls,
        Some(RelayTransport::Tcp) => return PathType::PathRelayTcp,
        _ => {}
    }
    if local.kind == Kind::Relay || remote.kind == Kind::Relay {
        return PathType::PathRelayUdp;
    }
    // Whatever the candidate types: a check that arrives before the peer's
    // candidate makes it peer-reflexive, also on a LAN (§12.6).
    let private = |c: &Cand| c.ip.is_some_and(is_private);
    if private(local) && private(remote) {
        return PathType::PathLan;
    }
    if local.ip.is_some_and(|ip| ip.is_ipv6()) {
        PathType::PathDirectV6
    } else {
        PathType::PathDirectV4
    }
}

/// Addresses that only make sense inside one network. Carrier-grade NAT
/// (100.64/10) is not: two hosts there are not on the same LAN.
fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.is_loopback(),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

/// Our relay candidates, at most this many remembered per connection.
const MAX_RELAY_CANDIDATES: usize = 64;

/// Which TURN server each relay candidate came from.
#[derive(Debug, Default)]
pub(crate) struct Routes {
    /// `(host, port)` of the URL given to the library → transport, region.
    servers: HashMap<(String, u16), (RelayTransport, String)>,
    /// `"<relay ip>:<port>"` of our relay candidates → server key.
    candidates: HashMap<String, (String, u16)>,
    /// Insertion order: the oldest is forgotten first (ICE restarts bring
    /// new candidates; the selected one is among the latest).
    order: VecDeque<String>,
}

impl Routes {
    pub(crate) fn add_server(
        &mut self,
        host: String,
        port: u16,
        transport: RelayTransport,
        region: &str,
    ) {
        self.servers
            .insert((host, port), (transport, region.to_owned()));
    }

    /// Servers of a new configuration; the old ones stay known, for the
    /// candidates that came from them.
    pub(crate) fn merge_servers(&mut self, other: Routes) {
        self.servers.extend(other.servers);
    }

    pub(crate) fn add_candidate(&mut self, address: &str, port: u16, url: &str) {
        let Some(t) = crate::turn_bridge::parse_turn_url(url) else {
            return;
        };
        let key = format!("{address}:{port}");
        if self
            .candidates
            .insert(key.clone(), (t.host, t.port))
            .is_none()
        {
            self.order.push_back(key);
        }
        while self.candidates.len() > MAX_RELAY_CANDIDATES {
            match self.order.pop_front() {
                Some(old) => {
                    self.candidates.remove(&old);
                }
                None => break,
            }
        }
    }

    /// Transport and region of one of our relay candidates.
    pub(crate) fn relay_of(&self, address: &str, port: u16) -> Option<&(RelayTransport, String)> {
        let server = self.candidates.get(&format!("{address}:{port}"))?;
        self.servers.get(server)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(kind: Kind, ip: &str, relay: Option<RelayTransport>) -> Cand {
        Cand {
            kind,
            ip: ip.parse().ok(),
            relay,
        }
    }

    #[test]
    fn the_table_in_order() {
        use Kind::*;
        use RelayTransport::*;
        let relay_tls = c(Relay, "198.51.100.7", Some(Tls));
        let relay_tcp = c(Relay, "198.51.100.7", Some(Tcp));
        let relay_udp = c(Relay, "198.51.100.7", Some(Udp));
        let host_lan = c(Host, "192.168.1.20", None);
        let host_lan2 = c(Host, "192.168.1.30", None);
        let srflx = c(ServerReflexive, "203.0.113.9", None);
        let srflx6 = c(ServerReflexive, "2001:db8::9", None);
        // Our own, by its base; the peer's, seen before its candidate.
        let srflx_lan = c(ServerReflexive, "192.168.1.20", None);
        let prflx_lan = c(PeerReflexive, "192.168.1.30", None);
        let prflx = c(PeerReflexive, "203.0.113.9", None);
        let relay_lan = c(Relay, "192.168.1.7", None);
        let host6 = c(Host, "2001:db8::10", None);
        let ula = c(Host, "fd12::1", None);
        let ula2 = c(Host, "fd12::2", None);
        let cgnat = c(Host, "100.64.0.5", None);
        let cgnat2 = c(Host, "100.64.0.6", None);
        let cases = [
            (&relay_tls, &srflx, PathType::PathRelayTls),
            (&relay_tcp, &relay_udp, PathType::PathRelayTcp),
            (&relay_udp, &srflx, PathType::PathRelayUdp),
            // The peer is relayed, we are not.
            (&srflx, &relay_udp, PathType::PathRelayUdp),
            (&host_lan, &host_lan2, PathType::PathLan),
            (&ula, &ula2, PathType::PathLan),
            (&host_lan, &prflx_lan, PathType::PathLan),
            (&srflx_lan, &host_lan2, PathType::PathLan),
            (&srflx_lan, &prflx_lan, PathType::PathLan),
            // A relay is one, wherever it stands.
            (&host_lan, &relay_lan, PathType::PathRelayUdp),
            // One public: not a LAN.
            (&host_lan, &srflx, PathType::PathDirectV4),
            (&host_lan, &prflx, PathType::PathDirectV4),
            (&srflx_lan, &prflx, PathType::PathDirectV4),
            (&cgnat, &cgnat2, PathType::PathDirectV4),
            (&srflx, &srflx, PathType::PathDirectV4),
            (&host6, &srflx6, PathType::PathDirectV6),
            (&srflx6, &host6, PathType::PathDirectV6),
        ];
        for (local, remote, want) in cases {
            assert_eq!(classify(local, remote), want, "{local:?} / {remote:?}");
        }
    }

    #[test]
    fn relay_candidates_map_to_their_server() {
        let mut r = Routes::default();
        r.add_server("127.0.0.1".into(), 50000, RelayTransport::Tls, "usw");
        r.add_server("turn.example.com".into(), 3478, RelayTransport::Udp, "usw");
        r.add_candidate("198.51.100.7", 61000, "turn:127.0.0.1:50000?transport=udp");
        r.add_candidate("198.51.100.7", 61001, "turn:turn.example.com:3478");
        r.add_candidate("198.51.100.7", 61002, "stun:turn.example.com:3478");
        assert_eq!(
            r.relay_of("198.51.100.7", 61000),
            Some(&(RelayTransport::Tls, "usw".to_owned()))
        );
        assert_eq!(
            r.relay_of("198.51.100.7", 61001).map(|x| x.0),
            Some(RelayTransport::Udp)
        );
        assert_eq!(r.relay_of("198.51.100.7", 61002), None);
        assert_eq!(r.relay_of("198.51.100.8", 61000), None);
    }

    #[test]
    fn remembered_candidates_are_bounded() {
        let mut r = Routes::default();
        for p in 0..(MAX_RELAY_CANDIDATES as u16 + 10) {
            r.add_candidate("198.51.100.7", 1000 + p, "turn:127.0.0.1:50000");
        }
        assert_eq!(r.candidates.len(), MAX_RELAY_CANDIDATES);
        // The newest are kept.
        let newest = 1000 + MAX_RELAY_CANDIDATES as u16 + 9;
        assert!(r.candidates.contains_key(&format!("198.51.100.7:{newest}")));
        assert!(!r.candidates.contains_key("198.51.100.7:1000"));
    }
}
