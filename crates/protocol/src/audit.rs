//! The agent's audit log format (`docs/stage2-audit-design.md` §2–§4):
//! one JSON object per line, each carrying the SHA-256 of the line before
//! it. The agent writes it; the controller parses the lines it gets over
//! the IPC (`AuditLogPage`) and exports them unchanged.
//!
//! Only metadata: no field can hold a password, code, key, token or
//! session content (AGENTS.md §6 rule 6). Strings that come from the
//! network go through [`Peer::new`], which bounds and filters them.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// No line is longer (the writer refuses longer ones).
pub const MAX_LINE_BYTES: usize = 2048;
/// No `seq` is larger; a line claiming more was altered (review L5).
pub const SEQ_LIMIT: u64 = 1 << 53;
/// `prev` of the first record ever written.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// One line of the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// From 1, consecutive across files.
    pub seq: u64,
    /// UTC milliseconds.
    pub at_ms: u64,
    /// SHA-256 (hex) of the previous line's bytes, without the newline.
    pub prev: String,
    #[serde(flatten)]
    pub event: Event,
}

impl Record {
    /// The line as written (no newline).
    pub fn to_line(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    pub fn parse(line: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(line)
    }
}

/// What happened (design §2.1). Unknown kinds (from a newer agent) parse
/// as [`Event::Unknown`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Event {
    AgentStarted {
        version: String,
        /// The previous run did not end with `agent_stopped`.
        unclean: bool,
    },
    AgentStopped {},
    SessionStarted {
        session: String,
        controller: Peer,
        auth: AuthMethod,
        grants: Vec<Grant>,
    },
    SessionEnded {
        session: String,
        controller: Peer,
        reason: EndReason,
        duration_s: u64,
        /// Permissions actually used.
        used: Vec<Grant>,
    },
    /// Authenticated, but someone else is operating (protocol §6.9 rule 3).
    SessionRefused {
        session: String,
        controller: Peer,
        reason: RefuseReason,
    },
    ControlSwitched {
        old_session: String,
        old_controller: Peer,
        new_session: String,
        new_controller: Peer,
        why: SwitchReason,
    },
    AuthFailed {
        session: String,
        controller: Peer,
        kind: FailKind,
    },
    /// Failures over the per-minute limit, and requests a lockout refused
    /// before authentication (design §2.3).
    AuthFailedSummary {
        count: u32,
        from_minute_ms: u64,
    },
    Lockout {
        kind: LockoutKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller: Option<Peer>,
        duration_s: u64,
    },
    PasswordSet {
        how: PasswordHow,
    },
    TotpEnabled {},
    TotpDisabled {},
    RecoveryCodesRegenerated {
        count: u32,
    },
    RecoveryCodeUsed {
        session: String,
        controller: Peer,
        left: u32,
    },
    /// Too many wrong current passwords on the settings page.
    SettingsLocked {
        duration_s: u64,
    },
    /// The code itself is never written.
    InviteCodeSet {},
    /// The signaling server assigned a new device ID.
    DeviceIdChanged {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous: Option<String>,
        device_id: String,
    },
    AuditChainBroken {
        at_seq: u64,
    },
    AuditPruned {
        up_to_seq: u64,
        why: PruneReason,
    },
    AuditPolicyChanged {
        from: Retention,
        to: Retention,
        source: PolicySource,
    },
    /// A controller may now connect without a password (task 2.9).
    TrustedDeviceAdded {
        controller: Peer,
        how: TrustAdded,
    },
    TrustedDeviceRemoved {
        controller: Peer,
        how: TrustRemoved,
    },
    /// The allow list or an option of the controller list changed.
    ControllerListChanged {
        change: ListChange,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller: Option<Peer>,
    },
    /// The stored controller list did not verify: nobody is trusted and
    /// the allow list is off until the owner resets it.
    ControllerListInvalid {
        reason: ListInvalid,
    },
    #[serde(other)]
    Unknown,
}

impl Event {
    /// The category the settings page filters by (design §5.1).
    pub fn category(&self) -> Category {
        match self {
            Event::SessionStarted { .. }
            | Event::SessionEnded { .. }
            | Event::SessionRefused { .. }
            | Event::ControlSwitched { .. } => Category::Sessions,
            Event::AuthFailed { .. }
            | Event::AuthFailedSummary { .. }
            | Event::Lockout { .. }
            | Event::RecoveryCodeUsed { .. } => Category::Failures,
            Event::PasswordSet { .. }
            | Event::TotpEnabled {}
            | Event::TotpDisabled {}
            | Event::RecoveryCodesRegenerated { .. }
            | Event::SettingsLocked { .. }
            | Event::InviteCodeSet {}
            | Event::DeviceIdChanged { .. }
            | Event::TrustedDeviceAdded { .. }
            | Event::TrustedDeviceRemoved { .. }
            | Event::ControllerListChanged { .. } => Category::Settings,
            Event::ControllerListInvalid { .. }
            | Event::AgentStarted { .. }
            | Event::AgentStopped {}
            | Event::AuditChainBroken { .. }
            | Event::AuditPruned { .. }
            | Event::AuditPolicyChanged { .. }
            | Event::Unknown => Category::System,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Sessions,
    Failures,
    Settings,
    System,
}

/// The controller of a session, as far as this side knows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peer {
    /// Signed in at the signaling server (canonical form), or `"?"`.
    pub device_id: String,
    /// The controller's public key in hex.
    pub pk: String,
    /// From the server's `PeerContext`: not verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    /// ISO 3166 alpha-2, from the server: not verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
}

impl Peer {
    /// Bounds and filters what the network supplied: a device ID that is
    /// not one becomes `"?"`, an address that does not parse or a country
    /// that is not two letters is left out.
    pub fn new(device_id: &str, pk: &[u8; 32], ip: Option<&str>, country: Option<&str>) -> Self {
        let device_id = match crate::device_id::DeviceId::parse(device_id) {
            Ok(d) => d.as_str().to_owned(),
            Err(_) => "?".to_owned(),
        };
        let ip = ip
            .and_then(|s| s.parse::<std::net::IpAddr>().ok())
            .map(|a| a.to_string());
        let country = country
            .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_alphabetic()))
            .map(str::to_ascii_uppercase);
        Self {
            device_id,
            pk: hex(pk),
            ip,
            country,
        }
    }

    /// The first 8 bytes of the key, as the settings page shows it.
    pub fn short_key(&self) -> &str {
        self.pk.get(..16).unwrap_or(&self.pk)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    Password,
    PasswordTotp,
    PasswordRecoveryCode,
    /// Trusted device (task 2.9).
    Device,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Grant {
    View,
    Input,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndReason {
    ControllerHangup,
    Lost,
    TakenOver,
    FingerprintMismatch,
    ConnectTimeout,
    Error,
    Shutdown,
    LocalUser,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefuseReason {
    InUseByOther,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchReason {
    Idle,
    SameController,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailKind {
    /// Malformed or unexpected messages.
    Protocol,
    Password,
    Proof,
    SecondFactor,
    Timeout,
    /// Refused by the allow list (task 2.9).
    NotAllowed,
    /// A fault on the agent's side; not counted against the controller.
    LocalFault,
    /// The controller gave up after the password step. With OPAQUE a
    /// wrong password ends this way: the controller notices it first.
    Abandoned,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockoutKind {
    Controller,
    Global,
    SecondFactor,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordHow {
    First,
    Change,
    ElevatedReset,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PruneReason {
    Age,
    Size,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustAdded {
    /// Someone at this computer clicked "Allow".
    LocalConfirm,
    /// Self-join was on.
    SelfJoin,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustRemoved {
    /// On this computer's settings page.
    RemovedByUser,
    /// The controller asked to be removed, in its session.
    RemovedByController,
    /// Unused for the configured number of days.
    Expired,
    /// "Also remove all trusted devices" when changing the password.
    PasswordChanged,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListChange {
    AllowlistOn,
    AllowlistOff,
    SelfJoinOn,
    SelfJoinOff,
    /// Added to the allow list (password still needed).
    Allowed,
    /// An allow-list entry removed.
    Removed,
    Renamed,
    /// An invalid list replaced by an empty one.
    Reset,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListInvalid {
    Unreadable,
    TooLarge,
    Malformed,
    BadSignature,
    OtherDevice,
    RolledBack,
    Missing,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySource {
    Config,
    Server,
    #[serde(other)]
    Unknown,
}

/// How long the log is kept (design §3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retention {
    pub keep_days: u32,
    pub max_mb: u32,
}

impl Retention {
    /// The floor no configuration or server can go below (design §3.4).
    pub const MIN: Self = Self {
        keep_days: 30,
        max_mb: 10,
    };
    pub const MAX: Self = Self {
        keep_days: 3650,
        max_mb: 1024,
    };
    pub const DEFAULT: Self = Self {
        keep_days: 180,
        max_mb: 50,
    };

    /// Within [`Self::MIN`]..=[`Self::MAX`].
    pub fn clamped(self) -> Self {
        Self {
            keep_days: self
                .keep_days
                .clamp(Self::MIN.keep_days, Self::MAX.keep_days),
            max_mb: self.max_mb.clamp(Self::MIN.max_mb, Self::MAX.max_mb),
        }
    }
}

impl Default for Retention {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// SHA-256 of a line (without its newline), in hex: the next line's `prev`.
pub fn hash_line(line: &[u8]) -> String {
    hex(&Sha256::digest(line))
}

/// Lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    s
}

/// Checks lines in order, as they are fed (design §4.3).
#[derive(Debug, Clone, Default)]
pub struct ChainCheck {
    /// The last line seen: its `seq` and hash.
    last: Option<(u64, String)>,
    /// The first `seq` where the chain does not hold.
    broken_at: Option<u64>,
    /// The highest `seq` seen in a line that parsed.
    max_seq: u64,
}

impl ChainCheck {
    /// A check that starts at the first line it is given (whose `prev`
    /// cannot be verified: older files may have been pruned).
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds the next line (no newline).
    pub fn feed(&mut self, line: &[u8]) {
        let hash = hash_line(line);
        // Longer than ever written, or numbered past the limit: altered.
        let parsed = Record::parse(line)
            .ok()
            .filter(|r| line.len() <= MAX_LINE_BYTES && r.seq <= SEQ_LIMIT);
        match parsed {
            Some(r) => {
                if let Some((seq, h)) = &self.last
                    && (r.seq != seq.saturating_add(1) || r.prev != *h)
                {
                    self.mark(r.seq.min(seq.saturating_add(1)));
                }
                self.max_seq = self.max_seq.max(r.seq);
                self.last = Some((r.seq, hash));
            }
            None => {
                let at = self.last.as_ref().map_or(1, |(s, _)| s.saturating_add(1));
                self.mark(at);
                // Keep chaining from the line as it is, so later lines are
                // judged against what is actually in the file.
                let seq = self.last.as_ref().map_or(0, |(s, _)| *s).saturating_add(1);
                self.max_seq = self.max_seq.max(seq);
                self.last = Some((seq, hash));
            }
        }
    }

    fn mark(&mut self, at: u64) {
        if self.broken_at.is_none() {
            self.broken_at = Some(at.max(1));
        }
    }

    /// Marks the chain broken at `at` (for checks outside the lines, such
    /// as a missing tail).
    pub fn mark_broken(&mut self, at: u64) {
        self.mark(at);
    }

    pub fn broken_at(&self) -> Option<u64> {
        self.broken_at
    }

    /// The `seq` and hash to continue from; `None` before any line.
    pub fn last(&self) -> Option<(u64, &str)> {
        self.last
            .as_ref()
            .map(|(s, h)| (*s.max(&self.max_seq), h.as_str()))
    }
}

/// Checks a whole log given as lines in order.
pub fn verify<'a>(lines: impl IntoIterator<Item = &'a [u8]>) -> Option<u64> {
    let mut c = ChainCheck::new();
    for l in lines {
        c.feed(l);
    }
    c.broken_at()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> Peer {
        Peer::new("12345678903", &[7; 32], Some("203.0.113.9"), Some("de"))
    }

    fn chain(events: Vec<Event>) -> Vec<Vec<u8>> {
        let mut prev = GENESIS.to_owned();
        events
            .into_iter()
            .enumerate()
            .map(|(i, event)| {
                let r = Record {
                    seq: i as u64 + 1,
                    at_ms: 1_000 * (i as u64 + 1),
                    prev: prev.clone(),
                    event,
                };
                let line = r.to_line().unwrap();
                prev = hash_line(&line);
                line
            })
            .collect()
    }

    fn sample() -> Vec<Vec<u8>> {
        chain(vec![
            Event::AgentStarted {
                version: "0.2.0".into(),
                unclean: false,
            },
            Event::SessionStarted {
                session: hex(&[1; 16]),
                controller: peer(),
                auth: AuthMethod::PasswordTotp,
                grants: vec![Grant::View, Grant::Input],
            },
            Event::AuthFailed {
                session: hex(&[2; 16]),
                controller: peer(),
                kind: FailKind::Password,
            },
            Event::SessionEnded {
                session: hex(&[1; 16]),
                controller: peer(),
                reason: EndReason::ControllerHangup,
                duration_s: 61,
                used: vec![Grant::View],
            },
            Event::AgentStopped {},
        ])
    }

    fn refs(lines: &[Vec<u8>]) -> Vec<&[u8]> {
        lines.iter().map(Vec::as_slice).collect()
    }

    #[test]
    fn records_round_trip_with_the_tag_first_class_fields() {
        for line in sample() {
            let r = Record::parse(&line).unwrap();
            assert_eq!(r.to_line().unwrap(), line);
        }
        let text = String::from_utf8(sample()[1].clone()).unwrap();
        assert!(
            text.starts_with(r#"{"seq":2,"at_ms":2000,"prev":""#),
            "{text}"
        );
        assert!(text.contains(r#""t":"session_started""#), "{text}");
        assert!(text.contains(r#""auth":"password_totp""#), "{text}");
    }

    #[test]
    fn unknown_events_and_values_still_parse() {
        let line = br#"{"seq":1,"at_ms":5,"prev":"x","t":"file_sent","name":"a.txt"}"#;
        assert_eq!(Record::parse(line).unwrap().event, Event::Unknown);
        let line = br#"{"seq":1,"at_ms":5,"prev":"x","t":"password_set","how":"by_magic"}"#;
        assert_eq!(
            Record::parse(line).unwrap().event,
            Event::PasswordSet {
                how: PasswordHow::Unknown
            }
        );
    }

    #[test]
    fn an_intact_chain_verifies() {
        let lines = sample();
        assert_eq!(verify(refs(&lines)), None);
        // From any later start (older files pruned).
        assert_eq!(verify(refs(&lines[2..])), None);
    }

    #[test]
    fn an_edited_line_breaks_the_chain_at_the_next_one() {
        let mut lines = sample();
        let edited = String::from_utf8(lines[1].clone())
            .unwrap()
            .replace("password_totp", "password");
        lines[1] = edited.into_bytes();
        assert_eq!(verify(refs(&lines)), Some(3));
    }

    #[test]
    fn removed_inserted_and_swapped_lines_are_found() {
        let lines = sample();
        let mut removed = lines.clone();
        removed.remove(2);
        assert_eq!(verify(refs(&removed)), Some(3));

        let mut inserted = lines.clone();
        inserted.insert(2, lines[1].clone());
        assert_eq!(verify(refs(&inserted)), Some(2));

        let mut swapped = lines.clone();
        swapped.swap(1, 2);
        assert_eq!(verify(refs(&swapped)), Some(2));
    }

    #[test]
    fn a_line_that_does_not_parse_breaks_the_chain() {
        let mut lines = sample();
        lines[3] = b"not json".to_vec();
        assert_eq!(verify(refs(&lines)), Some(4));
    }

    #[test]
    fn peer_fields_from_the_network_are_bounded() {
        let p = Peer::new(
            "not a device\nid",
            &[0xab; 32],
            Some("1.2.3.4\n{\"t\":\"x\"}"),
            Some("Deutschland"),
        );
        assert_eq!(p.device_id, "?");
        assert_eq!(p.ip, None);
        assert_eq!(p.country, None);
        assert_eq!(p.short_key(), "abababababababab");
        let p = Peer::new("123 4567 8903", &[0; 32], Some("2001:db8::1"), Some("cn"));
        assert_eq!(p.device_id, "12345678903");
        assert_eq!(p.ip.as_deref(), Some("2001:db8::1"));
        assert_eq!(p.country.as_deref(), Some("CN"));
    }

    #[test]
    fn records_stay_well_below_the_line_limit() {
        let r = Record {
            seq: u64::MAX,
            at_ms: u64::MAX,
            prev: GENESIS.into(),
            event: Event::ControlSwitched {
                old_session: hex(&[0xff; 16]),
                old_controller: Peer::new(
                    "12345678903",
                    &[0xff; 32],
                    Some("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"),
                    Some("DE"),
                ),
                new_session: hex(&[0xff; 16]),
                new_controller: Peer::new(
                    "12345678903",
                    &[0xff; 32],
                    Some("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"),
                    Some("DE"),
                ),
                why: SwitchReason::SameController,
            },
        };
        assert!(r.to_line().unwrap().len() < MAX_LINE_BYTES / 2);
    }

    #[test]
    fn retention_is_clamped() {
        let r = Retention {
            keep_days: 1,
            max_mb: 100_000,
        }
        .clamped();
        assert_eq!(
            r,
            Retention {
                keep_days: 30,
                max_mb: 1024
            }
        );
        assert_eq!(Retention::DEFAULT.clamped(), Retention::DEFAULT);
    }

    #[test]
    fn hashes_are_hex_sha256() {
        assert_eq!(
            hash_line(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(GENESIS.len(), 64);
    }
}
