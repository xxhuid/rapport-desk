//! Rate limits and lockouts for remote logins (protocol §6.7,
//! `docs/stage2-ratelimit-design.md` §2). The agent is the first gate and
//! the only one that can let anyone in; the signaling server keeps its own
//! counts as a second gate.
//!
//! | Dimension       | Trigger                       | Effect                                   |
//! |-----------------|-------------------------------|------------------------------------------|
//! | controller key  | 5 consecutive failures        | locked 15 min, doubling up to 24 h       |
//! | source IP       | 10 requests a minute          | `RATE_LIMITED` until the window frees up |
//! | device          | 30 failures a minute          | 10 min: trusted devices only             |
//! | second factor   | 5 wrong codes in 24 h         | 24 h: trusted devices only, owner warned |
//!
//! Trusted devices (`DEVICE` authentication, task 2.9) are only subject to
//! the IP limit: S does not verify `controller_pk`, so anyone could fail in
//! the owner's name and lock the owner's own devices out.
//!
//! Lock state survives restarts (`auth-limits.toml`); a failure is saved
//! before the attempt that caused it is handed out, so killing the agent
//! mid-login does not erase it. An unreadable file starts a device-wide
//! lockout rather than a clean slate.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rapport_crypto::identity::PUBLIC_KEY_LEN;
use rapport_session::establish::Attempt;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

pub type Pk = [u8; PUBLIC_KEY_LEN];

/// Consecutive failures before a controller key is locked out.
pub const MAX_FAILURES: u32 = 5;
/// The first lockout of a key; each further one doubles.
pub const LOCKOUT: Duration = Duration::from_secs(15 * 60);
pub const MAX_LOCKOUT: Duration = Duration::from_secs(24 * 3600);
/// A key with no failure (and no lockout) for this long starts afresh.
pub const LEVEL_RESET: Duration = Duration::from_secs(24 * 3600);
/// Failures per minute on this device, whatever the key (review H1 of
/// PR #28: the controller chooses its key).
pub const GLOBAL_MAX_FAILURES: usize = 30;
pub const GLOBAL_WINDOW: Duration = Duration::from_secs(60);
pub const GLOBAL_LOCKOUT: Duration = Duration::from_secs(10 * 60);
/// Connection requests per source IP (IPv6: per /64) and minute.
pub const IP_MAX_REQUESTS: usize = 10;
pub const IP_WINDOW: Duration = Duration::from_secs(60);
/// Wrong second-factor codes in [`SECOND_FACTOR_WINDOW`], from anyone.
pub const SECOND_FACTOR_MAX: usize = 5;
pub const SECOND_FACTOR_WINDOW: Duration = Duration::from_secs(24 * 3600);
pub const SECOND_FACTOR_LOCKOUT: Duration = Duration::from_secs(24 * 3600);

/// Keys and source addresses remembered at most.
const MAX_KEYS: usize = 4096;
const MAX_IPS: usize = 4096;
/// Lockout levels beyond this all mean [`MAX_LOCKOUT`].
const MAX_LEVEL: u32 = 16;
/// Lockout events waiting for the shell; more are logged and dropped.
const EVENT_QUEUE: usize = 64;
const FILE_VERSION: u32 = 1;

/// How the controller is to authenticate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthKind {
    /// OPAQUE (and later SPAKE2): something to guess.
    Password,
    /// A trusted device's signature (task 2.9): nothing to guess.
    Device,
}

/// Who is trying to log in.
#[derive(Debug, Clone, Copy)]
pub struct Caller<'a> {
    pub pk: &'a Pk,
    /// For notices and the audit log only; not trusted.
    pub device_id: &'a str,
    /// `PeerContext.controller_ip` from the server, if it parsed.
    pub ip: Option<IpAddr>,
    pub kind: AuthKind,
}

/// Why an attempt was not started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Locked out: try again in this many seconds.
    Locked(u32),
    /// The failure could not be saved: refuse rather than risk losing it.
    Fault,
}

/// Identifies a counted attempt, to withdraw it after a local fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttemptId(u64);

/// A second-factor code counted as wrong before it is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeId(u64);

/// A failure counted in advance; [`Attempt::succeed`] withdraws it.
pub struct Counted {
    pub attempt: Box<dyn Attempt>,
    pub id: AttemptId,
}

/// A lockout that just started (audit log and tray balloon).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lockout {
    pub kind: LockoutKind,
    pub retry_after_s: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockoutKind {
    /// One controller key; the device ID is the one it came with.
    Controller { device_id: String, pk: Pk },
    /// Too many failures on this device: trusted devices only.
    Global,
    /// Too many wrong codes: the password is probably known.
    SecondFactor,
}

/// Counts failed authentications (protocol §6.7, task 2.8).
pub trait AuthLimiter: Send + Sync {
    /// A `ConnectRequest` arrived: counts it against its source address and
    /// checks every lock that applies. `Err(retry_after_s)` when refused.
    fn admit(&self, caller: &Caller<'_>, now: Instant) -> Result<(), u32>;
    /// Checks again and counts a failure *now*, saved before this returns.
    /// Refused when locked: do not process KE1 then (review M1).
    fn begin_attempt(&self, caller: &Caller<'_>, now: Instant) -> Result<Counted, Refusal>;
    /// The attempt failed through a fault on this side, not the peer's
    /// doing: it does not count against the controller.
    fn withdraw(&self, pk: &Pk, id: AttemptId);
    /// A second-factor code is about to be checked: counts it as wrong
    /// first, saved before this returns, so sessions parked at the code
    /// step cannot submit more than the limit at once (review of PR #58,
    /// finding 1). Refused while the second-factor lockout lasts.
    fn begin_second_factor(&self, now: Instant) -> Result<CodeId, Refusal>;
    /// The code was right (or could not be checked through a fault on
    /// this side): it does not count.
    fn withdraw_second_factor(&self, id: CodeId);
    /// Lockout events, once; `None` if already taken or not offered.
    fn events(&self) -> Option<mpsc::Receiver<Lockout>> {
        None
    }
}

/// Milliseconds since the Unix epoch, derived from an `Instant` so callers
/// (and tests) keep passing monotonic times.
#[derive(Debug, Clone, Copy)]
struct Clock {
    base: Instant,
    base_ms: u64,
}

impl Clock {
    fn system() -> Self {
        let base_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        Self {
            base: Instant::now(),
            base_ms,
        }
    }

    fn ms(&self, now: Instant) -> u64 {
        let since = now.saturating_duration_since(self.base).as_millis();
        self.base_ms
            .saturating_add(u64::try_from(since).unwrap_or(u64::MAX))
    }
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn retry(until_ms: u64, now_ms: u64) -> u32 {
    let left_s = until_ms.saturating_sub(now_ms).div_ceil(1000).max(1);
    u32::try_from(left_s).unwrap_or(u32::MAX)
}

/// The lockout after `level` earlier ones: 15 min, 30 min, 1 h ... 24 h.
fn lockout_for(level: u32) -> Duration {
    LOCKOUT
        .checked_mul(1u32 << level.min(MAX_LEVEL))
        .map_or(MAX_LOCKOUT, |d| d.min(MAX_LOCKOUT))
}

/// IPv4 (and IPv4-mapped IPv6) per address, IPv6 per /64 (security §6.1).
fn ip_key(ip: Option<IpAddr>) -> Option<IpAddr> {
    match ip? {
        IpAddr::V4(v4) => Some(IpAddr::V4(v4)),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => Some(IpAddr::V4(v4)),
            None => {
                let mut seg = v6.segments();
                seg[4..].fill(0);
                Some(IpAddr::V6(seg.into()))
            }
        },
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Entry {
    failures: u32,
    /// Lockouts so far; the next one lasts `lockout_for(level)`.
    level: u32,
    locked_until: Option<u64>,
    /// The attempt whose failure caused the lockout (not saved).
    locked_by: Option<u64>,
    last_failure: u64,
}

#[derive(Debug, Default)]
struct State {
    keys: HashMap<Pk, Entry>,
    /// Attempts in progress or failed within [`GLOBAL_WINDOW`]: id, time,
    /// and whether it counted against its key (passwords only).
    recent: Vec<(u64, u64, bool)>,
    global_until: Option<u64>,
    /// Codes counted as wrong within [`SECOND_FACTOR_WINDOW`]: id, time.
    second_factor: Vec<(u64, u64)>,
    second_factor_until: Option<u64>,
    /// The code whose count caused the lockout (not saved).
    second_factor_locked_by: Option<u64>,
    /// Connection requests per source (memory only).
    ips: HashMap<Option<IpAddr>, Vec<u64>>,
    next_id: u64,
}

impl State {
    /// `Err(retry_after_s)` while a lock applies to this caller.
    fn locked(&mut self, c: &Caller<'_>, now: u64) -> Result<(), u32> {
        if c.kind == AuthKind::Device {
            return Ok(());
        }
        for until in [&mut self.global_until, &mut self.second_factor_until] {
            match *until {
                Some(u) if now < u => return Err(retry(u, now)),
                Some(_) => *until = None,
                None => {}
            }
        }
        let Some(e) = self.keys.get_mut(c.pk) else {
            return Ok(());
        };
        match e.locked_until {
            Some(u) if now < u => return Err(retry(u, now)),
            Some(u) => {
                // Over; the next failure locks again at once, for longer.
                // The quiet day before the level resets starts now, not at
                // the last failure, or a day-long lockout would reset it.
                e.last_failure = e.last_failure.max(u);
                e.locked_until = None;
                e.locked_by = None;
                e.failures = MAX_FAILURES - 1;
            }
            None => {}
        }
        if now.saturating_sub(e.last_failure) >= ms(LEVEL_RESET) {
            self.keys.remove(c.pk);
        }
        Ok(())
    }

    fn prune(&mut self, now: u64) {
        self.recent
            .retain(|(_, t, _)| now.saturating_sub(*t) < ms(GLOBAL_WINDOW));
        self.second_factor
            .retain(|(_, t)| now.saturating_sub(*t) < ms(SECOND_FACTOR_WINDOW));
        if self.keys.len() >= MAX_KEYS {
            self.keys.retain(|_, e| {
                e.locked_until.is_some_and(|u| now < u)
                    || (e.level > 0 && now.saturating_sub(e.last_failure) < ms(LEVEL_RESET))
            });
        }
        while self.keys.len() >= MAX_KEYS {
            // Everything left is locked or escalated: drop the one that
            // matters least (its lockout ends first).
            let Some(pk) = self
                .keys
                .iter()
                .min_by_key(|(_, e)| e.locked_until.unwrap_or(0))
                .map(|(pk, _)| *pk)
            else {
                break;
            };
            self.keys.remove(&pk);
        }
    }

    /// Counts one request from `ip`; `Err(retry_after_s)` over the limit.
    fn count_request(&mut self, ip: Option<IpAddr>, now: u64) -> Result<(), u32> {
        let window = ms(IP_WINDOW);
        if self.ips.len() >= MAX_IPS && !self.ips.contains_key(&ip) {
            self.ips.retain(|_, v| {
                v.retain(|t| now.saturating_sub(*t) < window);
                !v.is_empty()
            });
            if self.ips.len() >= MAX_IPS {
                // Thousands of sources within a minute: stop tracking new
                // ones rather than refuse them (which would shut out
                // trusted devices too, review of PR #58 finding 3); the
                // key and device-wide limits still apply.
                return Ok(());
            }
        }
        let times = self.ips.entry(ip).or_default();
        times.retain(|t| now.saturating_sub(*t) < window);
        if times.len() >= IP_MAX_REQUESTS {
            let oldest = times.first().copied().unwrap_or(now);
            return Err(retry(oldest + window, now));
        }
        times.push(now);
        Ok(())
    }
}

/// What `auth-limits.toml` holds. Times are UTC Unix milliseconds.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Saved {
    version: u32,
    #[serde(default)]
    keys: Vec<SavedKey>,
    #[serde(default)]
    global_failures_ms: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    global_until_ms: Option<u64>,
    #[serde(default)]
    second_factor_failures_ms: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    second_factor_until_ms: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SavedKey {
    /// Hex of the 32-byte controller public key.
    pk: String,
    failures: u32,
    level: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    locked_until_ms: Option<u64>,
    last_failure_ms: u64,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Pk> {
    if s.len() != PUBLIC_KEY_LEN * 2 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; PUBLIC_KEY_LEN];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

impl Saved {
    fn from_state(st: &State) -> Self {
        let mut keys: Vec<SavedKey> = st
            .keys
            .iter()
            .map(|(pk, e)| SavedKey {
                pk: hex(pk),
                failures: e.failures,
                level: e.level,
                locked_until_ms: e.locked_until,
                last_failure_ms: e.last_failure,
            })
            .collect();
        keys.sort_by(|a, b| a.pk.cmp(&b.pk));
        Self {
            version: FILE_VERSION,
            keys,
            global_failures_ms: st.recent.iter().map(|(_, t, _)| *t).collect(),
            global_until_ms: st.global_until,
            second_factor_failures_ms: st.second_factor.iter().map(|(_, t)| *t).collect(),
            second_factor_until_ms: st.second_factor_until,
        }
    }

    /// Into memory, with every time clamped to what the rules allow from
    /// `now`: a clock set back must not turn into a year-long lockout.
    fn into_state(self, now: u64) -> Option<State> {
        if self.version != FILE_VERSION {
            return None;
        }
        let past = |t: u64| t.min(now);
        let until = |t: Option<u64>, max: Duration| t.map(|t| t.min(now.saturating_add(ms(max))));
        let mut st = State::default();
        for k in self.keys {
            let pk = unhex(&k.pk)?;
            st.keys.insert(
                pk,
                Entry {
                    failures: k.failures.min(MAX_FAILURES),
                    level: k.level.min(MAX_LEVEL),
                    locked_until: until(k.locked_until_ms, MAX_LOCKOUT),
                    locked_by: None,
                    last_failure: past(k.last_failure_ms),
                },
            );
        }
        for t in self.global_failures_ms {
            let id = st.next_id;
            st.next_id += 1;
            // After a restart nothing withdraws these, so which key they
            // counted against no longer matters.
            st.recent.push((id, past(t), false));
        }
        st.global_until = until(self.global_until_ms, GLOBAL_LOCKOUT);
        for t in self.second_factor_failures_ms {
            let id = st.next_id;
            st.next_id += 1;
            st.second_factor.push((id, past(t)));
        }
        st.second_factor_until = until(self.second_factor_until_ms, SECOND_FACTOR_LOCKOUT);
        st.prune(now);
        Some(st)
    }
}

struct Inner {
    state: Mutex<State>,
    /// `None`: memory only (tests).
    path: Option<PathBuf>,
    clock: Clock,
    events: mpsc::Sender<Lockout>,
    receiver: Mutex<Option<mpsc::Receiver<Lockout>>>,
}

/// The agent's limiter.
#[derive(Clone)]
pub struct AuthLimits {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for AuthLimits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthLimits")
            .field("path", &self.inner.path)
            .finish_non_exhaustive()
    }
}

impl Default for AuthLimits {
    fn default() -> Self {
        Self::memory()
    }
}

impl AuthLimits {
    /// Not saved anywhere (tests).
    pub fn memory() -> Self {
        Self::with(None, Clock::system(), State::default())
    }

    /// Loads `path`. A missing file is a clean slate; one that cannot be
    /// read or parsed starts a device-wide lockout (design §2.2), since
    /// treating it as empty would let anyone who can break the file reset
    /// the counts.
    pub fn open(path: &Path) -> Self {
        Self::open_with(path, Clock::system())
    }

    fn open_with(path: &Path, clock: Clock) -> Self {
        let now = clock.ms(clock.base);
        let loaded = match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str::<Saved>(&text)
                .ok()
                .and_then(|s| s.into_state(now)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(State::default()),
            Err(e) => {
                tracing::warn!("cannot read {}: {e}", path.display());
                None
            }
        };
        let (state, damaged) = match loaded {
            Some(st) => (st, false),
            None => {
                tracing::warn!(
                    "login limits file {} is damaged; password logins paused for {} minutes",
                    path.display(),
                    GLOBAL_LOCKOUT.as_secs() / 60
                );
                let st = State {
                    global_until: Some(now + ms(GLOBAL_LOCKOUT)),
                    ..State::default()
                };
                (st, true)
            }
        };
        let me = Self::with(Some(path.to_owned()), clock, state);
        if damaged {
            if let Err(e) = me.save(&me.lock()) {
                tracing::warn!("cannot rewrite {}: {e}", path.display());
            }
            me.emit(Lockout {
                kind: LockoutKind::Global,
                retry_after_s: retry(now + ms(GLOBAL_LOCKOUT), now),
            });
        }
        me
    }

    fn with(path: Option<PathBuf>, clock: Clock, state: State) -> Self {
        let (tx, rx) = mpsc::channel(EVENT_QUEUE);
        Self {
            inner: Arc::new(Inner {
                state: Mutex::new(state),
                path,
                clock,
                events: tx,
                receiver: Mutex::new(Some(rx)),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn now_ms(&self, now: Instant) -> u64 {
        self.inner.clock.ms(now)
    }

    fn save(&self, st: &State) -> std::io::Result<()> {
        let Some(path) = &self.inner.path else {
            return Ok(());
        };
        let text = toml::to_string(&Saved::from_state(st)).map_err(std::io::Error::other)?;
        rapport_keystore::write_atomic(path, text.as_bytes()).map_err(std::io::Error::other)
    }

    fn emit(&self, l: Lockout) {
        tracing::warn!(
            "login lockout: {:?}, {} s",
            match &l.kind {
                LockoutKind::Controller { device_id, .. } => format!("controller {device_id}"),
                LockoutKind::Global => "device-wide".to_owned(),
                LockoutKind::SecondFactor => "second factor".to_owned(),
            },
            l.retry_after_s
        );
        if self.inner.events.try_send(l).is_err() {
            tracing::debug!("lockout event dropped (queue full or no listener)");
        }
    }

    fn succeed(&self, pk: &Pk, id: u64) {
        let mut st = self.lock();
        st.recent.retain(|(i, _, _)| *i != id);
        // A success clears the record, and the lockout only if this very
        // attempt caused it (counted in advance); not one that other
        // attempts caused meanwhile (review L6).
        if st
            .keys
            .get(pk)
            .is_some_and(|e| e.locked_until.is_none() || e.locked_by == Some(id))
        {
            st.keys.remove(pk);
        }
        if let Err(e) = self.save(&st) {
            // The failure stays on disk: stricter, not looser.
            tracing::warn!("cannot save login limits: {e}");
        }
    }
}

impl AuthLimiter for AuthLimits {
    fn admit(&self, caller: &Caller<'_>, now: Instant) -> Result<(), u32> {
        let now = self.now_ms(now);
        let mut st = self.lock();
        st.count_request(ip_key(caller.ip), now)?;
        st.locked(caller, now)
    }

    fn begin_attempt(&self, caller: &Caller<'_>, now: Instant) -> Result<Counted, Refusal> {
        let now = self.now_ms(now);
        let mut st = self.lock();
        st.locked(caller, now).map_err(Refusal::Locked)?;
        st.prune(now);
        let id = st.next_id;
        st.next_id += 1;
        st.recent.push((id, now, caller.kind == AuthKind::Password));
        let mut events = Vec::new();
        if st.recent.len() >= GLOBAL_MAX_FAILURES && st.global_until.is_none_or(|u| u <= now) {
            let until = now + ms(GLOBAL_LOCKOUT);
            st.global_until = Some(until);
            events.push(Lockout {
                kind: LockoutKind::Global,
                retry_after_s: retry(until, now),
            });
        }
        // A trusted device's failure is not the key's: anyone can claim
        // the key (design §2.4).
        if caller.kind == AuthKind::Password {
            let e = st.keys.entry(*caller.pk).or_default();
            e.failures = e.failures.saturating_add(1);
            e.last_failure = now;
            if e.failures >= MAX_FAILURES && e.locked_until.is_none() {
                let until = now + ms(lockout_for(e.level));
                e.locked_until = Some(until);
                e.locked_by = Some(id);
                e.level = e.level.saturating_add(1).min(MAX_LEVEL);
                events.push(Lockout {
                    kind: LockoutKind::Controller {
                        device_id: caller.device_id.to_owned(),
                        pk: *caller.pk,
                    },
                    retry_after_s: retry(until, now),
                });
            }
        }
        if let Err(e) = self.save(&st) {
            tracing::error!("cannot save login limits; login refused: {e}");
            return Err(Refusal::Fault);
        }
        drop(st);
        for ev in events {
            self.emit(ev);
        }
        Ok(Counted {
            attempt: Box::new(LimitedAttempt {
                limits: self.clone(),
                pk: *caller.pk,
                id,
            }),
            id: AttemptId(id),
        })
    }

    fn withdraw(&self, pk: &Pk, AttemptId(id): AttemptId) {
        let mut st = self.lock();
        let Some(pos) = st.recent.iter().position(|(i, _, _)| *i == id) else {
            // Already withdrawn, succeeded or aged out.
            return;
        };
        let (_, _, counted_for_key) = st.recent.remove(pos);
        // A trusted-device attempt never counted against the key, so it
        // must not take a failure off it either (review finding 4).
        if counted_for_key && let Some(e) = st.keys.get_mut(pk) {
            e.failures = e.failures.saturating_sub(1);
            if e.locked_by == Some(id) {
                e.locked_until = None;
                e.locked_by = None;
                e.level = e.level.saturating_sub(1);
            }
        }
        if let Err(e) = self.save(&st) {
            tracing::warn!("cannot save login limits: {e}");
        }
    }

    fn begin_second_factor(&self, now: Instant) -> Result<CodeId, Refusal> {
        let now = self.now_ms(now);
        let mut st = self.lock();
        match st.second_factor_until {
            Some(u) if now < u => return Err(Refusal::Locked(retry(u, now))),
            Some(_) => {
                st.second_factor_until = None;
                st.second_factor_locked_by = None;
            }
            None => {}
        }
        st.prune(now);
        let id = st.next_id;
        st.next_id += 1;
        st.second_factor.push((id, now));
        let mut event = None;
        if st.second_factor.len() >= SECOND_FACTOR_MAX {
            let until = now + ms(SECOND_FACTOR_LOCKOUT);
            st.second_factor_until = Some(until);
            st.second_factor_locked_by = Some(id);
            event = Some(Lockout {
                kind: LockoutKind::SecondFactor,
                retry_after_s: retry(until, now),
            });
        }
        if let Err(e) = self.save(&st) {
            tracing::error!("cannot save login limits; code not checked: {e}");
            return Err(Refusal::Fault);
        }
        drop(st);
        if let Some(ev) = event {
            self.emit(ev);
        }
        Ok(CodeId(id))
    }

    fn withdraw_second_factor(&self, CodeId(id): CodeId) {
        let mut st = self.lock();
        let before = st.second_factor.len();
        st.second_factor.retain(|(i, _)| *i != id);
        if st.second_factor.len() == before {
            return;
        }
        // The code that would have locked was right: lift the lockout it
        // caused (the owner's fifth try after four typos). Not one that
        // other codes caused meanwhile.
        if st.second_factor_locked_by == Some(id) {
            st.second_factor_until = None;
            st.second_factor_locked_by = None;
        }
        if let Err(e) = self.save(&st) {
            // The count stays on disk: stricter, not looser.
            tracing::warn!("cannot save login limits: {e}");
        }
    }

    fn events(&self) -> Option<mpsc::Receiver<Lockout>> {
        self.inner
            .receiver
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

struct LimitedAttempt {
    limits: AuthLimits,
    pk: Pk,
    id: u64,
}

impl Attempt for LimitedAttempt {
    fn succeed(self: Box<Self>) {
        self.limits.succeed(&self.pk, self.id);
    }
}

/// Lets at most one balloon of each kind through per interval (design
/// §2.5); the audit log still gets every lockout.
#[derive(Debug, Default)]
pub struct NoticeGate {
    last: HashMap<u8, Instant>,
}

/// Balloons of one kind at most this often.
pub const NOTICE_INTERVAL: Duration = Duration::from_secs(10 * 60);

impl NoticeGate {
    pub fn allow(&mut self, kind: &LockoutKind, now: Instant) -> bool {
        let k = match kind {
            LockoutKind::Controller { .. } => 0,
            LockoutKind::Global => 1,
            LockoutKind::SecondFactor => 2,
        };
        match self.last.get(&k) {
            Some(t) if now.saturating_duration_since(*t) < NOTICE_INTERVAL => false,
            _ => {
                self.last.insert(k, now);
                true
            }
        }
    }
}

#[cfg(test)]
mod tests;
