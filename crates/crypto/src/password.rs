//! Long-term password rules (`docs/security.md` §4.2,
//! `docs/stage2-unattended-design.md` §6).
//!
//! * [`normalize`]: Unicode NFC, applied before a password becomes OPAQUE
//!   input on both sides (protocol §6.3.1), so the same password typed with
//!   different input methods gives the same bytes;
//! * [`check`]: the rules a new password must meet. The agent is the
//!   authority; the user interface may only give hints.
//!
//! `zxcvbn` copies the password into its own, unzeroized buffers while it
//! scores it. That memory belongs to the same process that already holds
//! the password; the rules need it and nothing better is available.

use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

/// At least this many characters (Unicode scalar values, after NFC).
pub const MIN_CHARS: usize = 12;
/// At most this many characters, so scoring stays fast.
pub const MAX_CHARS: usize = 128;
/// The lowest acceptable `zxcvbn` score (0–4).
pub const MIN_SCORE: u8 = 3;

/// Why a new password was refused. Codes only: the user interface turns
/// them into localized text (protocol §3.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    TooShort,
    TooLong,
    /// Contains this device's ID, in any common spelling.
    ContainsDeviceId,
    /// `zxcvbn` score below [`MIN_SCORE`]. `warning` and `suggestions` are
    /// `zxcvbn`'s feedback as kebab-case codes, e.g.
    /// `this-is-a-common-password`.
    TooWeak {
        score: u8,
        warning: Option<String>,
        suggestions: Vec<String>,
    },
}

impl Rejection {
    /// The `rule` argument of `ErrorCode::PASSWORD_REJECTED`.
    pub fn rule(&self) -> &'static str {
        match self {
            Self::TooShort => "too_short",
            Self::TooLong => "too_long",
            Self::ContainsDeviceId => "contains_device_id",
            Self::TooWeak { .. } => "too_weak",
        }
    }
}

/// The password in Unicode Normalization Form C.
pub fn normalize(password: &str) -> Zeroizing<String> {
    Zeroizing::new(password.nfc().collect())
}

/// Checks a new password (already [`normalize`]d). `device_id` is this
/// device's 11-digit ID, if it has one; `user_inputs` are other words tied
/// to this computer (user name, computer name), which `zxcvbn` treats as
/// easy to guess.
pub fn check(
    password: &str,
    device_id: Option<&str>,
    user_inputs: &[&str],
) -> Result<(), Rejection> {
    let chars = password.chars().count();
    if chars < MIN_CHARS {
        return Err(Rejection::TooShort);
    }
    if chars > MAX_CHARS {
        return Err(Rejection::TooLong);
    }
    if let Some(id) = device_id.filter(|id| !id.is_empty())
        && contains_device_id(password, id)
    {
        return Err(Rejection::ContainsDeviceId);
    }
    let mut inputs: Vec<&str> = vec!["rapport", "灵犀", "lingxi"];
    inputs.extend(user_inputs.iter().copied().filter(|s| !s.is_empty()));
    if let Some(id) = device_id {
        inputs.push(id);
    }
    let entropy = zxcvbn::zxcvbn(password, &inputs);
    let score = u8::from(entropy.score());
    if score >= MIN_SCORE {
        return Ok(());
    }
    let (warning, suggestions) = match entropy.feedback() {
        Some(f) => (
            f.warning().map(|w| kebab(&format!("{w:?}"))),
            f.suggestions()
                .iter()
                .map(|s| kebab(&format!("{s:?}")))
                .collect(),
        ),
        None => (None, Vec::new()),
    };
    Err(Rejection::TooWeak {
        score,
        warning,
        suggestions,
    })
}

/// Whether the digits of `password`, with spaces, dashes and dots removed,
/// contain the device ID. Catches `12345678903`, `123 4567 8903` and
/// `123-4567-8903`, also inside a longer password.
fn contains_device_id(password: &str, id: &str) -> bool {
    let id: String = id.chars().filter(char::is_ascii_digit).collect();
    if id.is_empty() {
        return false;
    }
    let squeezed: Zeroizing<String> = Zeroizing::new(
        password
            .chars()
            .filter(|c| !matches!(c, ' ' | '-' | '.' | '_'))
            .collect(),
    );
    squeezed.contains(&id)
}

/// `ThisIsACommonPassword` → `this-is-a-common-password`.
fn kebab(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 8);
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('-');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "12345678903";

    #[test]
    fn length_limits_count_characters_not_bytes() {
        assert_eq!(check("Ab1!xyz", None, &[]), Err(Rejection::TooShort));
        // 11 Chinese characters are 33 bytes but still too short.
        assert_eq!(
            check("远程桌面密码真的很长啊", None, &[]),
            Err(Rejection::TooShort)
        );
        // 129 characters.
        let long = "x".repeat(MAX_CHARS + 1);
        assert_eq!(check(&long, None, &[]), Err(Rejection::TooLong));
    }

    #[test]
    fn common_and_patterned_passwords_are_too_weak() {
        for weak in [
            "password1234",
            "qwertyuiop12",
            "aaaaaaaaaaaa",
            "abcdefghijkl",
            "123456789012",
            "iloveyou2024",
        ] {
            match check(weak, None, &[]) {
                Err(Rejection::TooWeak { score, .. }) => assert!(score < MIN_SCORE, "{weak}"),
                other => panic!("{weak}: {other:?}"),
            }
        }
    }

    #[test]
    fn weak_feedback_is_kebab_case_codes() {
        let Err(Rejection::TooWeak { warning, .. }) = check("password1234", None, &[]) else {
            panic!("accepted a common password");
        };
        let w = warning.expect("zxcvbn explains common passwords");
        assert!(w.chars().all(|c| c.is_ascii_lowercase() || c == '-'), "{w}");
        assert_eq!(kebab("ThisIsACommonPassword"), "this-is-a-common-password");
    }

    #[test]
    fn strong_passwords_pass() {
        for strong in [
            "correct horse battery staple",
            "Vk9#qL2m!xR7pT",
            "雨后的西湖边有三只白鹭在散步",
            "mein Fahrrad ist grün und laut",
        ] {
            assert_eq!(
                check(strong, Some(ID), &["alice", "DESKTOP-7Q2"]),
                Ok(()),
                "{strong}"
            );
        }
    }

    #[test]
    fn the_device_id_is_refused_in_any_spelling() {
        for p in [
            "my pc 12345678903 is great",
            "zebra-123 4567 8903-lantern",
            "123-4567-8903 quiet orchid",
        ] {
            assert_eq!(
                check(p, Some(ID), &[]),
                Err(Rejection::ContainsDeviceId),
                "{p}"
            );
        }
        // Without a device ID the same password is judged on strength only.
        assert_ne!(
            check("123-4567-8903 quiet orchid", None, &[]),
            Err(Rejection::ContainsDeviceId)
        );
    }

    #[test]
    fn user_inputs_make_a_password_weaker() {
        let p = "wangxiaoming2024";
        let with = check(p, None, &["wangxiaoming"]);
        assert!(matches!(with, Err(Rejection::TooWeak { .. })), "{with:?}");
    }

    #[test]
    fn nfc_makes_composed_and_decomposed_input_equal() {
        let composed = "caf\u{e9} au lait tr\u{e8}s chaud";
        let decomposed = "cafe\u{301} au lait tre\u{300}s chaud";
        assert_ne!(composed.as_bytes(), decomposed.as_bytes());
        assert_eq!(*normalize(composed), *normalize(decomposed));
        // ASCII is unchanged.
        assert_eq!(*normalize("plain ascii"), "plain ascii");
    }

    #[test]
    fn rule_codes() {
        assert_eq!(Rejection::TooShort.rule(), "too_short");
        assert_eq!(Rejection::TooLong.rule(), "too_long");
        assert_eq!(Rejection::ContainsDeviceId.rule(), "contains_device_id");
        let weak = Rejection::TooWeak {
            score: 1,
            warning: None,
            suggestions: vec![],
        };
        assert_eq!(weak.rule(), "too_weak");
    }
}
