//! Device ID allocation (`docs/protocol.md` §2.2).

use rapport_protocol::device_id::DeviceId;

/// Number of random digits before the check digit.
const BODY_DIGITS: usize = 10;
const BODY_MIN: u64 = 1_000_000_000;
const BODY_SPAN: u64 = 9_000_000_000;

/// Draws a random ID body: 10 digits, first one 1–9, uniformly.
pub fn random_body() -> Result<String, getrandom::Error> {
    // Rejection sampling keeps the distribution uniform.
    let limit = u64::MAX - (u64::MAX % BODY_SPAN);
    loop {
        let mut buf = [0u8; 8];
        getrandom::fill(&mut buf)?;
        let x = u64::from_le_bytes(buf);
        if x < limit {
            return Ok((BODY_MIN + x % BODY_SPAN).to_string());
        }
    }
}

/// Whether `body` is a reserved pattern: all digits equal, a run that steps
/// up or down by one (wrapping 9↔0, e.g. `1234567890`), or a period-2
/// repetition (`1212121212`).
pub fn is_reserved(body: &str) -> bool {
    let d: Vec<u8> = body.bytes().map(|b| b.wrapping_sub(b'0')).collect();
    if d.len() < 2 {
        return true;
    }
    let steps = |delta: u8| d.windows(2).all(|w| w[1] == (w[0] + delta) % 10);
    let period2 = d.iter().skip(2).zip(&d).all(|(a, b)| a == b);
    steps(0) || steps(1) || steps(9) || period2
}

/// Draws a non-reserved random ID with its Luhn check digit.
pub fn new_device_id() -> Result<DeviceId, getrandom::Error> {
    loop {
        let body = random_body()?;
        debug_assert_eq!(body.len(), BODY_DIGITS);
        if is_reserved(&body) {
            continue;
        }
        if let Some(id) = DeviceId::from_body(&body) {
            return Ok(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_patterns() {
        for r in [
            "1111111111",
            "1234567890",
            "9876543210",
            "3456789012",
            "1212121212",
            "9090909090",
        ] {
            assert!(is_reserved(r), "{r}");
        }
        for ok in ["1234567891", "1212121213", "8271635490"] {
            assert!(!is_reserved(ok), "{ok}");
        }
    }

    #[test]
    fn generated_ids_are_valid() -> Result<(), getrandom::Error> {
        for _ in 0..200 {
            let id = new_device_id()?;
            let s = id.as_str();
            assert_eq!(s.len(), BODY_DIGITS + 1);
            assert!(!s.starts_with('0'));
            assert!(!is_reserved(&s[..BODY_DIGITS]));
            assert_eq!(DeviceId::parse(s).as_ref(), Ok(&id));
        }
        Ok(())
    }
}
