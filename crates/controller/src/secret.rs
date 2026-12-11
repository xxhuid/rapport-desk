//! What the user types to log in (`docs/stage2-client-design.md` §6.2,
//! §6.4): kept in Rust from the moment the UI hands it over, wiped when
//! dropped, and never printed (AGENTS.md §5, §6).

use std::fmt;

use zeroize::Zeroizing;

/// The agent's long-term password.
pub struct Password(Zeroizing<String>);

impl Password {
    /// Takes the string as typed (not trimmed: spaces may be part of it),
    /// in Unicode NFC like the agent stores it (protocol §6.3.1).
    pub fn new(s: String) -> Self {
        let typed = Zeroizing::new(s);
        Self(rapport_crypto::password::normalize(&typed))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Both entries of a new password are the same (constant time).
    pub fn same_as(&self, other: &Password) -> bool {
        use subtle::ConstantTimeEq;
        self.0.len() == other.0.len() && bool::from(self.0.as_bytes().ct_eq(other.0.as_bytes()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password([REDACTED])")
    }
}

/// A TOTP code (6 digits) or a recovery code (`XXXXX-XXXXX`).
pub struct SecondFactorCode(Zeroizing<String>);

/// The code is neither 6 digits nor a recovery code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadCodeFormat;

impl SecondFactorCode {
    /// Checks the format only (the agent decides whether it is right).
    /// Spaces are dropped; anything else is kept as typed, so a recovery
    /// code's letters and dash reach the agent unchanged.
    pub fn parse(input: &str) -> Result<Self, BadCodeFormat> {
        let code: Zeroizing<String> = Zeroizing::new(input.chars().filter(|c| *c != ' ').collect());
        let b = code.as_bytes();
        let totp = b.len() == 6 && b.iter().all(u8::is_ascii_digit);
        let recovery = b.len() == 11
            && b[5] == b'-'
            && b[..5].iter().chain(&b[6..]).all(u8::is_ascii_alphanumeric);
        if totp || recovery {
            Ok(Self(code))
        } else {
            Err(BadCodeFormat)
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecondFactorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecondFactorCode([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_are_nfc() {
        let typed = Password::new("cafe\u{301} au lait".into());
        assert_eq!(typed.as_bytes(), "caf\u{e9} au lait".as_bytes());
        // Spaces are kept.
        assert_eq!(Password::new(" a b ".into()).as_bytes(), b" a b ");
        // Two entries typed differently but equal after NFC match.
        assert!(typed.same_as(&Password::new("caf\u{e9} au lait".into())));
        assert!(!typed.same_as(&Password::new("cafe au lait".into())));
        assert!(!typed.same_as(&Password::new("caf\u{e9} au lai".into())));
    }

    #[test]
    fn debug_never_shows_the_secret() {
        let p = Password::new("hunter2 hunter2".into());
        assert_eq!(format!("{p:?}"), "Password([REDACTED])");
        let c = SecondFactorCode::parse("123456").unwrap();
        assert_eq!(format!("{c:?}"), "SecondFactorCode([REDACTED])");
    }

    #[test]
    fn code_formats() {
        assert_eq!(
            SecondFactorCode::parse("123 456").unwrap().as_str(),
            "123456"
        );
        assert_eq!(
            SecondFactorCode::parse("AB12C-9XYZ0").unwrap().as_str(),
            "AB12C-9XYZ0"
        );
        for bad in [
            "",
            "12345",
            "1234567",
            "12345a",
            "AB12C9XYZ0",
            "AB12C-9XYZ",
            "AB12C_9XYZ0",
            "ÄB12C-9XYZ0",
        ] {
            assert!(SecondFactorCode::parse(bad).is_err(), "{bad:?}");
        }
    }
}
