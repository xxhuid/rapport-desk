//! Input arbitration (`docs/protocol.md` §6.9 rules 2 and 5,
//! `docs/stage2-agent-design.md` §6.6): decides whose keyboard and mouse
//! input reaches the injector. Pure logic; the caller passes the time.
//!
//! * Nobody holds input: the first active session that sends input gets it.
//! * The holder keeps it while it is *operating*: input in the last
//!   [`REMOTE_IDLE_RELEASE`], or a key or mouse button still held down.
//! * Input from anyone else is dropped, with a rate-limited notice.
//! * Local physical input wins over everything for [`LOCAL_IDLE_RELEASE`]:
//!   remote input is dropped except releases (stage 3 feeds local input).

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use rapport_crypto::SessionId;
use rapport_input::{MouseButton, MouseEvent};
use rapport_session::agent::InputCommand;

/// The holder loses input after this long without input (nothing held).
pub const REMOTE_IDLE_RELEASE: Duration = Duration::from_secs(5);
/// Remote input is held back this long after the last local input.
pub const LOCAL_IDLE_RELEASE: Duration = Duration::from_secs(3);
/// At most one notice per session in this interval.
pub const NOTICE_INTERVAL: Duration = Duration::from_secs(5);
/// Held keys and buttons tracked per holder; more are injected but not
/// tracked (a real keyboard cannot hold this many).
const MAX_HELD: usize = 64;

/// Why remote input was dropped, for the notice to the controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Another session holds input (`Notice{INPUT_HELD_BY_OTHER}`).
    HeldBy(SessionId),
    /// Someone is using the local keyboard or mouse
    /// (`Notice{LOCAL_INPUT_ACTIVE}`).
    LocalInput,
    /// The session is being replaced (no notice: it is about to end).
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Inject the command. With `release_first`, run `ReleaseAll` before it:
    /// input just changed hands.
    Inject { release_first: bool },
    /// Drop the command; send a notice if `notify` is set.
    Drop { refusal: Refusal, notify: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Held {
    Key(u32),
    Button(MouseButton),
}

#[derive(Debug)]
struct Holder {
    session: SessionId,
    last_input: Instant,
    held: HashSet<Held>,
}

impl Holder {
    fn operating(&self, now: Instant) -> bool {
        !self.held.is_empty()
            || now.saturating_duration_since(self.last_input) < REMOTE_IDLE_RELEASE
    }

    /// Tracks presses and releases. Returns whether `cmd` releases something.
    fn track(&mut self, cmd: &InputCommand) -> bool {
        let (item, down) = match cmd {
            InputCommand::Key { hid_usage, down } => (Held::Key(*hid_usage), *down),
            InputCommand::Mouse(MouseEvent::Button { button, down }) => {
                (Held::Button(*button), *down)
            }
            _ => return false,
        };
        if down {
            if self.held.len() < MAX_HELD {
                self.held.insert(item);
            }
            false
        } else {
            self.held.remove(&item);
            true
        }
    }
}

/// A command that only lets go of something (key up, button up).
fn is_release(cmd: &InputCommand) -> bool {
    matches!(
        cmd,
        InputCommand::Key { down: false, .. }
            | InputCommand::Mouse(MouseEvent::Button { down: false, .. })
    )
}

#[derive(Debug, Default)]
pub struct InputArbiter {
    holder: Option<Holder>,
    last_local_input: Option<Instant>,
    last_notice: HashMap<SessionId, Instant>,
    /// Sessions being replaced: their input is dropped from the moment the
    /// control policy decided (security review L2).
    revoked: HashSet<SessionId>,
}

impl InputArbiter {
    #[allow(dead_code)]
    pub fn new() -> Self {
        Self::default()
    }

    /// The session holding input, if any (idle or not).
    pub fn holder(&self) -> Option<SessionId> {
        self.holder.as_ref().map(|h| h.session)
    }

    /// Whether the holder is operating (`ControlPolicy` asks this).
    pub fn is_operating(&self, now: Instant) -> bool {
        self.holder.as_ref().is_some_and(|h| h.operating(now))
    }

    fn local_active(&self, now: Instant) -> bool {
        self.last_local_input
            .is_some_and(|t| now.saturating_duration_since(t) < LOCAL_IDLE_RELEASE)
    }

    fn refuse(&mut self, session: SessionId, refusal: Refusal, now: Instant) -> Verdict {
        let notify = match self.last_notice.get(&session) {
            Some(t) if now.saturating_duration_since(*t) < NOTICE_INTERVAL => false,
            _ => {
                self.last_notice.insert(session, now);
                true
            }
        };
        Verdict::Drop { refusal, notify }
    }

    /// Input from an active session that is allowed to send input (its
    /// `Permission::Input` was checked by `AgentSession`).
    pub fn on_remote_input(
        &mut self,
        session: SessionId,
        cmd: &InputCommand,
        now: Instant,
    ) -> Verdict {
        if self.revoked.contains(&session) {
            return Verdict::Drop {
                refusal: Refusal::Revoked,
                notify: false,
            };
        }
        let mut release_first = false;
        match &mut self.holder {
            Some(h) if h.session == session => {}
            Some(h) if h.operating(now) => {
                let holder = h.session;
                return self.refuse(session, Refusal::HeldBy(holder), now);
            }
            // Free, or the holder went idle: this session takes over.
            other => {
                release_first = other.is_some();
                *other = Some(Holder {
                    session,
                    last_input: now,
                    held: HashSet::new(),
                });
            }
        }
        let local = self.local_active(now);
        let Some(h) = self.holder.as_mut() else {
            return Verdict::Inject { release_first };
        };
        h.last_input = now;
        if local {
            // Releases still go through so nothing stays stuck (rule 5).
            if is_release(cmd) {
                h.track(cmd);
                return Verdict::Inject { release_first };
            }
            return self.refuse(session, Refusal::LocalInput, now);
        }
        h.track(cmd);
        Verdict::Inject { release_first }
    }

    /// The holder sent `ReleaseAll` (`InputMessage.release_all`). Returns
    /// whether to run it: only the holder's request is executed.
    pub fn on_release_all(&mut self, session: SessionId) -> bool {
        match &mut self.holder {
            Some(h) if h.session == session => {
                h.held.clear();
                true
            }
            _ => false,
        }
    }

    /// The session ended, was replaced or lost its input permission.
    /// Returns whether it held input (then run `ReleaseAll`).
    pub fn release(&mut self, session: SessionId) -> bool {
        self.last_notice.remove(&session);
        self.revoked.remove(&session);
        if self.holder.as_ref().is_some_and(|h| h.session == session) {
            self.holder = None;
            true
        } else {
            false
        }
    }

    /// The control policy replaces `session`: from now on its input is
    /// dropped. Returns whether it held input (then run `ReleaseAll`).
    /// [`release`](Self::release) forgets it when the session ends.
    pub fn revoke(&mut self, session: SessionId) -> bool {
        self.revoked.insert(session);
        if self.holder.as_ref().is_some_and(|h| h.session == session) {
            self.holder = None;
            true
        } else {
            false
        }
    }

    /// Physical input on the local keyboard or mouse (stage 3 hooks).
    /// Returns true when remote input just started to yield and the holder
    /// had something pressed: run `ReleaseAll` so no key stays down.
    // Called by the local input hooks (stage 3).
    #[allow(dead_code)]
    pub fn on_local_input(&mut self, now: Instant) -> bool {
        let starting = !self.local_active(now);
        self.last_local_input = Some(now);
        match &mut self.holder {
            Some(h) if starting && !h.held.is_empty() => {
                h.held.clear();
                true
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(n: u8) -> SessionId {
        SessionId::from_bytes(&[n; 16]).unwrap()
    }

    fn key(down: bool) -> InputCommand {
        InputCommand::Key { hid_usage: 4, down }
    }

    fn button(down: bool) -> InputCommand {
        InputCommand::Mouse(MouseEvent::Button {
            button: MouseButton::Left,
            down,
        })
    }

    fn mv() -> InputCommand {
        InputCommand::Mouse(MouseEvent::MoveAbsolute {
            display_id: 1,
            x: 10,
            y: 10,
        })
    }

    const INJECT: Verdict = Verdict::Inject {
        release_first: false,
    };

    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn first_come_first_served_then_idle_release() {
        let t = Instant::now();
        let mut a = InputArbiter::new();
        assert!(!a.is_operating(t));
        assert_eq!(a.on_remote_input(sid(1), &mv(), t), INJECT);
        assert_eq!(a.holder(), Some(sid(1)));
        assert!(a.is_operating(t));
        assert_eq!(
            a.on_remote_input(sid(2), &mv(), t + s(1)),
            Verdict::Drop {
                refusal: Refusal::HeldBy(sid(1)),
                notify: true
            }
        );
        // Still operating just under 5 s after its last input.
        assert!(a.is_operating(t + Duration::from_millis(4_999)));
        assert!(!a.is_operating(t + s(5)));
        assert_eq!(
            a.on_remote_input(sid(2), &mv(), t + s(5)),
            Verdict::Inject {
                release_first: true
            }
        );
        assert_eq!(a.holder(), Some(sid(2)));
    }

    #[test]
    fn holding_a_button_keeps_input_past_the_idle_time() {
        let t = Instant::now();
        let mut a = InputArbiter::new();
        a.on_remote_input(sid(1), &button(true), t);
        assert!(a.is_operating(t + s(60)));
        assert!(matches!(
            a.on_remote_input(sid(2), &mv(), t + s(60)),
            Verdict::Drop { .. }
        ));
        a.on_remote_input(sid(1), &button(false), t + s(61));
        assert!(a.is_operating(t + s(65)));
        assert!(!a.is_operating(t + s(66)));
    }

    #[test]
    fn held_keys_count_as_operating_and_text_does_not_change_them() {
        let t = Instant::now();
        let mut a = InputArbiter::new();
        a.on_remote_input(sid(1), &key(true), t);
        a.on_remote_input(sid(1), &InputCommand::Text("x".into()), t);
        assert!(a.is_operating(t + s(30)));
        a.on_remote_input(sid(1), &key(false), t + s(30));
        assert!(!a.is_operating(t + s(35)));
        a.on_remote_input(sid(1), &InputCommand::Text("y".into()), t + s(40));
        assert!(!a.is_operating(t + s(45)));
    }

    #[test]
    fn notices_are_rate_limited_per_session() {
        let t = Instant::now();
        let mut a = InputArbiter::new();
        a.on_remote_input(sid(1), &key(true), t);
        let notify = |v| match v {
            Verdict::Drop { notify, .. } => notify,
            Verdict::Inject { .. } => panic!("injected"),
        };
        assert!(notify(a.on_remote_input(sid(2), &mv(), t)));
        assert!(!notify(a.on_remote_input(sid(2), &mv(), t + s(4))));
        assert!(notify(a.on_remote_input(sid(3), &mv(), t + s(4))));
        assert!(notify(a.on_remote_input(sid(2), &mv(), t + s(5))));
    }

    #[test]
    fn release_frees_input_and_reports_the_holder() {
        let t = Instant::now();
        let mut a = InputArbiter::new();
        a.on_remote_input(sid(1), &key(true), t);
        assert!(!a.release(sid(2)));
        assert!(a.release(sid(1)));
        assert_eq!(a.holder(), None);
        assert!(!a.is_operating(t));
        // Right after, another session can take it without a ReleaseAll.
        assert_eq!(a.on_remote_input(sid(2), &mv(), t), INJECT);
    }

    #[test]
    fn release_all_only_from_the_holder() {
        let t = Instant::now();
        let mut a = InputArbiter::new();
        a.on_remote_input(sid(1), &key(true), t);
        assert!(!a.on_release_all(sid(2)));
        assert!(a.is_operating(t + s(10)));
        assert!(a.on_release_all(sid(1)));
        assert!(!a.is_operating(t + s(10)));
        assert_eq!(a.holder(), Some(sid(1)));
    }

    #[test]
    fn local_input_wins_but_releases_go_through() {
        let t = Instant::now();
        let mut a = InputArbiter::new();
        a.on_remote_input(sid(1), &key(true), t);
        // Remote holds a key: yielding starts with a ReleaseAll.
        assert!(a.on_local_input(t + s(1)));
        assert!(!a.on_local_input(t + s(2)));
        assert_eq!(
            a.on_remote_input(sid(1), &mv(), t + s(2)),
            Verdict::Drop {
                refusal: Refusal::LocalInput,
                notify: true
            }
        );
        assert_eq!(a.on_remote_input(sid(1), &key(false), t + s(3)), INJECT);
        // 3 s after the last local input, remote input works again.
        assert_eq!(a.on_remote_input(sid(1), &mv(), t + s(5)), INJECT);
        assert_eq!(a.holder(), Some(sid(1)));
    }

    #[test]
    fn local_input_with_nothing_held_needs_no_release() {
        let t = Instant::now();
        let mut a = InputArbiter::new();
        assert!(!a.on_local_input(t));
        a.on_remote_input(sid(1), &mv(), t + s(4));
        assert!(!a.on_local_input(t + s(4)));
    }

    #[test]
    fn held_set_is_bounded() {
        let t = Instant::now();
        let mut a = InputArbiter::new();
        for k in 0..1000 {
            let v = a.on_remote_input(
                sid(1),
                &InputCommand::Key {
                    hid_usage: k,
                    down: true,
                },
                t,
            );
            assert_eq!(v, INJECT);
        }
        assert!(a.holder.as_ref().is_some_and(|h| h.held.len() == MAX_HELD));
    }

    #[test]
    fn a_revoked_session_cannot_take_input() {
        // Review L2: replaced sessions lose input at once, even if they
        // were idle and would otherwise take it now.
        let mut a = InputArbiter::default();
        let t0 = Instant::now();
        assert!(matches!(
            a.on_remote_input(sid(1), &key(true), t0),
            Verdict::Inject { .. }
        ));
        assert!(a.revoke(sid(1)), "it held input");
        assert_eq!(a.holder(), None);
        assert_eq!(
            a.on_remote_input(sid(1), &key(false), t0),
            Verdict::Drop {
                refusal: Refusal::Revoked,
                notify: false
            }
        );
        // The new session takes input.
        assert!(matches!(
            a.on_remote_input(sid(2), &key(true), t0),
            Verdict::Inject { .. }
        ));
        // Ending the old session forgets it.
        assert!(!a.release(sid(1)));
        assert!(!a.revoke(sid(3)));
    }
}
