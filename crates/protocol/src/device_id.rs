//! Device IDs: random digits plus a Luhn check digit, shown as `3-4-4`
//! (`docs/protocol.md` §2.2). The ID is only a "house number"; identity is
//! the device public key.

use std::fmt;
use thiserror::Error;

/// Minimum length including the check digit (10 random + 1).
pub const MIN_LEN: usize = 11;
/// Allows the planned extension to more digits without a protocol change.
pub const MAX_LEN: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DeviceId(String);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DeviceIdError {
    #[error("device ID contains a character that is not a digit")]
    NotDigits,
    #[error("device ID has the wrong length")]
    BadLength,
    #[error("device ID must not start with 0")]
    LeadingZero,
    #[error("device ID check digit does not match")]
    BadCheckDigit,
}

impl DeviceId {
    /// Parses user input, ignoring spaces and `-`.
    pub fn parse(input: &str) -> Result<Self, DeviceIdError> {
        let digits: String = input.chars().filter(|c| *c != ' ' && *c != '-').collect();
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DeviceIdError::NotDigits);
        }
        if !(MIN_LEN..=MAX_LEN).contains(&digits.len()) {
            return Err(DeviceIdError::BadLength);
        }
        if digits.starts_with('0') {
            return Err(DeviceIdError::LeadingZero);
        }
        let (body, check) = digits.split_at(digits.len() - 1);
        if luhn_check_digit(body) != check.as_bytes()[0] - b'0' {
            return Err(DeviceIdError::BadCheckDigit);
        }
        Ok(Self(digits))
    }

    /// Builds an ID from its random part by appending the check digit.
    /// Returns `None` if `body` is empty, not all digits, or starts with 0.
    pub fn from_body(body: &str) -> Option<Self> {
        if body.is_empty() || !body.bytes().all(|b| b.is_ascii_digit()) || body.starts_with('0') {
            return None;
        }
        let check = char::from(b'0' + luhn_check_digit(body));
        Some(Self(format!("{body}{check}")))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Display form: a group of 3, then groups of 4.
impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.0.as_str();
        let (first, mut rest) = s.split_at(3.min(s.len()));
        f.write_str(first)?;
        while !rest.is_empty() {
            let (chunk, tail) = rest.split_at(4.min(rest.len()));
            write!(f, " {chunk}")?;
            rest = tail;
        }
        Ok(())
    }
}

/// Luhn check digit for a string of ASCII digits.
fn luhn_check_digit(body: &str) -> u8 {
    let sum: u32 = body
        .bytes()
        .rev()
        .enumerate()
        .map(|(i, b)| {
            let d = u32::from(b - b'0');
            if i % 2 == 0 {
                let x = d * 2;
                if x > 9 { x - 9 } else { x }
            } else {
                d
            }
        })
        .sum();
    let digit = (10 - sum % 10) % 10;
    // digit is always in 0..=9.
    u8::try_from(digit).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn luhn_known_value() {
        // Classic example: 7992739871 -> check digit 3.
        assert_eq!(luhn_check_digit("7992739871"), 3);
    }

    #[test]
    fn build_parse_and_format() {
        let id = DeviceId::from_body("1234567890").unwrap();
        assert_eq!(id.as_str(), "12345678903");
        assert_eq!(id.to_string(), "123 4567 8903");
        assert_eq!(DeviceId::parse("123 4567 8903").unwrap(), id);
        assert_eq!(DeviceId::parse("123-4567-8903").unwrap(), id);
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(
            DeviceId::parse("123 4567 8904"),
            Err(DeviceIdError::BadCheckDigit)
        );
        assert_eq!(DeviceId::parse("1234"), Err(DeviceIdError::BadLength));
        assert_eq!(
            DeviceId::parse("1234567890a"),
            Err(DeviceIdError::NotDigits)
        );
        // Full-width digits are not ASCII digits.
        assert_eq!(
            DeviceId::parse("\u{ff11}2345678903"),
            Err(DeviceIdError::NotDigits)
        );
        assert_eq!(
            DeviceId::parse("02345678903"),
            Err(DeviceIdError::LeadingZero)
        );
        assert!(DeviceId::from_body("0123456789").is_none());
        assert!(DeviceId::from_body("").is_none());
    }

    #[test]
    fn single_digit_typos_are_caught() {
        let id = DeviceId::from_body("5839201746").unwrap();
        let s = id.as_str().as_bytes();
        for pos in 1..s.len() {
            for d in b'0'..=b'9' {
                if d == s[pos] {
                    continue;
                }
                let mut t = s.to_vec();
                t[pos] = d;
                let t = String::from_utf8(t).unwrap();
                assert!(DeviceId::parse(&t).is_err(), "typo not caught: {t}");
            }
        }
    }

    #[test]
    fn longer_ids_format_in_groups() {
        let id = DeviceId::from_body("12345678901").unwrap();
        let s = id.as_str();
        assert_eq!(s.len(), 12);
        assert_eq!(id.to_string(), format!("123 4567 8901 {}", &s[11..]));
    }
}
