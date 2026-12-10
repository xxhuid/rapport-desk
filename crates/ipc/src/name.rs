//! Pipe names (design §2.1).
//!
//! Named pipe names are shared by the whole computer, so stage 2's name
//! carries the user's SID: several signed-in users can each run an agent.
//! A name can still be taken first by someone else, which is why both
//! sides check who is on the other end ([`crate::peer`]).

use std::path::Path;

const BASE: &str = r"\\.\pipe\rapport-agent";

/// The agent's pipe for `user_sid`, or for one data directory when the
/// agent runs with `--data-dir` (like its single-instance mutex).
pub fn pipe_name(user_sid: &str, data_dir: Option<&Path>) -> String {
    match data_dir {
        None => format!("{BASE}-{user_sid}"),
        Some(dir) => format!("{BASE}-{user_sid}-{}", data_dir_tag(dir)),
    }
}

/// 16 hex digits naming a data directory: FNV-1a of the absolute,
/// lower-cased path (stable across builds, unlike `DefaultHasher`).
pub fn data_dir_tag(dir: &Path) -> String {
    let dir = std::path::absolute(dir).unwrap_or_else(|_| dir.to_owned());
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in dir.to_string_lossy().to_lowercase().bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{h:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(
            pipe_name("S-1-5-21-1-2-3-1001", None),
            r"\\.\pipe\rapport-agent-S-1-5-21-1-2-3-1001"
        );
        let dir = std::env::temp_dir().join("Rapport-Test");
        let tag = data_dir_tag(&dir);
        assert_eq!(tag.len(), 16);
        assert_eq!(
            tag,
            data_dir_tag(&std::env::temp_dir().join("rapport-test"))
        );
        assert_ne!(tag, data_dir_tag(&std::env::temp_dir().join("other")));
        assert_eq!(
            pipe_name("S-1-5-18", Some(&dir)),
            format!(r"\\.\pipe\rapport-agent-S-1-5-18-{tag}")
        );
    }
}
