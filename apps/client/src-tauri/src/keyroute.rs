//! Routes captured keys to sessions (`docs/stage2-client-design.md` §8.2).
//!
//! The process has one low-level keyboard hook (in its helper process,
//! `keyboard.rs`); its keys go to the session whose video window has the
//! keyboard focus, not to "the" session. When focus moves from one session
//! to another, or back to this computer, every key still held for the old
//! session is released there first, so the remote computer never keeps a
//! key down.
//!
//! Platform-independent so the rules are tested on every platform.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;

/// Where a session's keys go (its network task).
pub trait KeySink {
    fn key(&self, hid: u32, down: bool);
}

pub struct KeyboardRouter<Id, S> {
    /// The session whose video window has the keyboard; `None` while keys
    /// belong to this computer.
    focused: Option<Id>,
    sinks: HashMap<Id, S>,
    /// Keys sent down to each session and not yet up.
    pressed: HashMap<Id, HashSet<u32>>,
}

impl<Id, S> Default for KeyboardRouter<Id, S> {
    fn default() -> Self {
        Self {
            focused: None,
            sinks: HashMap::new(),
            pressed: HashMap::new(),
        }
    }
}

impl<Id: Copy + Eq + Hash, S: KeySink> KeyboardRouter<Id, S> {
    /// A session that takes keys (not view-only). Replaces an earlier sink
    /// of the same session.
    pub fn add(&mut self, id: Id, sink: S) {
        self.sinks.insert(id, sink);
    }

    /// The session ended. Returns true if it had the keyboard, which is then
    /// back with this computer. Its held keys are not released: its network
    /// task is gone.
    pub fn remove(&mut self, id: Id) -> bool {
        self.sinks.remove(&id);
        self.pressed.remove(&id);
        let had_focus = self.focused == Some(id);
        if had_focus {
            self.focused = None;
        }
        had_focus
    }

    pub fn is_empty(&self) -> bool {
        self.sinks.is_empty()
    }

    pub fn focused(&self) -> Option<Id> {
        self.focused
    }

    /// Moves the keyboard to `to` (`None`: this computer), releasing what
    /// the previous session still holds. A session that is not registered
    /// cannot take the keyboard.
    pub fn focus(&mut self, to: Option<Id>) {
        let to = to.filter(|id| self.sinks.contains_key(id));
        if self.focused == to {
            return;
        }
        if let Some(old) = self.focused.take() {
            self.release(old);
        }
        self.focused = to;
    }

    /// A key from the hook. Returns false if no session has the keyboard
    /// (the key is dropped: the hook only captures while a video window is
    /// focused, so this is a race with a focus change).
    pub fn key(&mut self, hid: u32, down: bool) -> bool {
        let Some(id) = self.focused else {
            return false;
        };
        let Some(sink) = self.sinks.get(&id) else {
            return false;
        };
        let held = self.pressed.entry(id).or_default();
        if down {
            held.insert(hid);
        } else {
            held.remove(&hid);
        }
        sink.key(hid, down);
        true
    }

    fn release(&mut self, id: Id) {
        let Some(held) = self.pressed.remove(&id) else {
            return;
        };
        if let Some(sink) = self.sinks.get(&id) {
            let mut keys: Vec<u32> = held.into_iter().collect();
            keys.sort_unstable();
            for hid in keys {
                sink.key(hid, false);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    type Log = Rc<RefCell<Vec<(u8, u32, bool)>>>;

    struct Sink(u8, Log);

    impl KeySink for Sink {
        fn key(&self, hid: u32, down: bool) {
            self.1.borrow_mut().push((self.0, hid, down));
        }
    }

    fn router() -> (KeyboardRouter<u8, Sink>, Log) {
        let log = Log::default();
        let mut r = KeyboardRouter::default();
        r.add(1, Sink(1, log.clone()));
        r.add(2, Sink(2, log.clone()));
        (r, log)
    }

    const A: u32 = 0x04;
    const SHIFT: u32 = 0xE1;

    #[test]
    fn keys_go_to_the_focused_session_only() {
        let (mut r, log) = router();
        assert!(!r.key(A, true), "nobody has the keyboard yet");
        r.focus(Some(2));
        assert!(r.key(A, true));
        assert!(r.key(A, false));
        assert_eq!(*log.borrow(), vec![(2, A, true), (2, A, false)]);
    }

    #[test]
    fn switching_sessions_releases_held_keys_first() {
        let (mut r, log) = router();
        r.focus(Some(1));
        r.key(SHIFT, true);
        r.key(A, true);
        r.key(A, false);
        log.borrow_mut().clear();
        r.focus(Some(2));
        // Shift was still down on session 1.
        assert_eq!(*log.borrow(), vec![(1, SHIFT, false)]);
        r.key(A, true);
        assert_eq!(log.borrow().last(), Some(&(2, A, true)));
    }

    #[test]
    fn back_to_this_computer_releases_too() {
        let (mut r, log) = router();
        r.focus(Some(1));
        r.key(A, true);
        r.focus(None);
        assert_eq!(log.borrow().last(), Some(&(1, A, false)));
        assert_eq!(r.focused(), None);
        // Focusing the same place again sends nothing.
        let n = log.borrow().len();
        r.focus(None);
        assert_eq!(log.borrow().len(), n);
    }

    #[test]
    fn ending_the_focused_session_gives_the_keyboard_back() {
        let (mut r, log) = router();
        r.focus(Some(1));
        r.key(A, true);
        assert!(r.remove(1));
        assert_eq!(r.focused(), None);
        assert!(!r.key(A, false));
        // Nothing went to the ended session after it was removed.
        assert_eq!(*log.borrow(), vec![(1, A, true)]);
        assert!(!r.remove(2), "session 2 did not have the keyboard");
        assert!(r.is_empty());
    }

    #[test]
    fn unknown_sessions_cannot_take_the_keyboard() {
        let (mut r, _log) = router();
        r.focus(Some(9));
        assert_eq!(r.focused(), None);
    }
}
