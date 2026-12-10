//! Invite codes for device registration (`docs/protocol.md` §4.2,
//! ADR 0004 part 1): 16 characters from the temporary-password alphabet
//! (80 bits), shown as `XXXX-XXXX-XXXX-XXXX`; input ignores case, spaces and
//! `-`. An invite code is a secret: it is zeroized on drop and never printed
//! by `Debug`.

use std::fmt;

use zeroize::Zeroizing;

/// `security.md` §4.3: no 0, O, 1 or I.
pub const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
/// Characters in a code (5 bits each).
pub const LEN: usize = 16;

/// A well-formed invite code in canonical form (upper case, no separators).
#[derive(Clone, PartialEq, Eq)]
pub struct InviteCode(Zeroizing<String>);

impl InviteCode {
    /// Parses user input. `None` if it is not 16 characters from
    /// [`ALPHABET`] once spaces and `-` are removed and letters upper-cased.
    pub fn parse(input: &str) -> Option<Self> {
        let mut s = Zeroizing::new(String::with_capacity(LEN));
        for c in input.chars() {
            if c == ' ' || c == '-' {
                continue;
            }
            let c = c.to_ascii_uppercase();
            if !c.is_ascii() || !ALPHABET.contains(&(c as u8)) || s.len() == LEN {
                return None;
            }
            s.push(c);
        }
        (s.len() == LEN).then_some(Self(s))
    }

    /// Builds a code from 16 random values; each uses its low 5 bits.
    pub fn from_random(values: &[u8; LEN]) -> Self {
        let mut s = Zeroizing::new(String::with_capacity(LEN));
        for v in values {
            s.push(char::from(ALPHABET[usize::from(v & 0x1f)]));
        }
        Self(s)
    }

    /// Canonical form, as sent in `Register.invite_code` and hashed by the
    /// server.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `XXXX-XXXX-XXXX-XXXX`, for showing once to whoever created it.
    pub fn display(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(LEN + 3));
        for (i, c) in self.0.chars().enumerate() {
            if i > 0 && i % 4 == 0 {
                out.push('-');
            }
            out.push(c);
        }
        out
    }
}

impl fmt::Debug for InviteCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteCode([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_is_normalized() {
        let c = InviteCode::parse("abcd-efgh 2345-6789").expect("valid");
        assert_eq!(c.as_str(), "ABCDEFGH23456789");
        assert_eq!(c.display().as_str(), "ABCD-EFGH-2345-6789");
        assert_eq!(InviteCode::parse(c.display().as_str()), Some(c));
    }

    #[test]
    fn malformed_input_is_rejected() {
        for bad in [
            "",
            "ABCDEFGH2345678",   // 15
            "ABCDEFGH234567899", // 17
            "ABCDEFGH2345678O",  // O
            "ABCDEFGH23456781",  // 1
            "ABCDEFGH2345678I",  // I
            "ABCDEFGH2345678é",
            "ABCDEFGH_2345678",
            "ABCDEFGH2345678\u{FF21}", // full-width A
        ] {
            assert!(InviteCode::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn random_codes_use_the_alphabet() {
        let mut v = [0u8; LEN];
        for (i, b) in v.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37);
        }
        let c = InviteCode::from_random(&v);
        assert!(InviteCode::parse(c.as_str()).is_some());
    }

    #[test]
    fn debug_hides_the_code() {
        let c = InviteCode::parse("ABCDEFGH23456789").expect("valid");
        assert!(!format!("{c:?}").contains("ABCD"));
    }
}
