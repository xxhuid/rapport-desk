//! TOTP second factor and recovery codes (`docs/security.md` §4.5).
//!
//! - RFC 6238: HMAC-SHA1, 30-second steps, 6 digits, one step of tolerance on
//!   either side, so it works with common authenticator apps.
//! - A code is accepted at most once: the verifier remembers the last time
//!   step it accepted and rejects that step and every earlier one.
//! - Ten one-time recovery codes. A stores only keyed hashes
//!   `HMAC-SHA256(k_rc, "rapport/v1/recovery-code" ‖ code)` with
//!   `k_rc = HMAC-SHA256(totp_secret, "rapport/v1/recovery-code-key")`, so the
//!   stored hashes alone cannot be brute-forced offline (50-bit codes). Keep
//!   them in the same protected store as the TOTP secret, and generate new
//!   codes whenever the TOTP secret changes.
//!
//! The secret and the step state live on A. After an accepted code, callers
//! must persist [`TotpVerifier::last_used_step`] (and the remaining recovery
//! codes) *before* letting the session in: otherwise a crash in between lets
//! the same code work again after restart. A rejected TOTP or recovery code
//! counts as a failed authentication, with its own stricter limit (§4.4).

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use subtle::{ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater};
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result, fixed};
use crate::schedule::hmac_sha256;

/// Length of a TOTP secret (160 bits, as RFC 4226 recommends for SHA-1).
pub const TOTP_SECRET_LEN: usize = 20;
/// Seconds per time step.
pub const TOTP_PERIOD_S: u64 = 30;
/// Digits per code.
pub const TOTP_DIGITS: usize = 6;
/// Accepted steps on each side of the current one.
const SKEW_STEPS: u64 = 1;

// The keyed SHA-1 state holds the TOTP secret; fail to compile if it stops
// being wiped on drop.
const _: fn() = || {
    fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    wiped_on_drop::<sha1::block_api::Sha1Core>();
    wiped_on_drop::<hmac::digest::CtOutput<Hmac<Sha1>>>();
};

/// A TOTP shared secret. Zeroized on drop; `Debug` is redacted.
#[derive(Clone)]
pub struct TotpSecret(Zeroizing<[u8; TOTP_SECRET_LEN]>);

impl TotpSecret {
    /// Generates a new secret from the OS RNG.
    pub fn generate() -> Result<Self> {
        let mut secret = Zeroizing::new([0u8; TOTP_SECRET_LEN]);
        getrandom::fill(secret.as_mut()).map_err(|_| CryptoError::Rng)?;
        Ok(Self(secret))
    }

    /// Loads a stored secret.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(Self(Zeroizing::new(fixed("TOTP secret", bytes)?)))
    }

    /// The bytes to store (secret).
    pub fn to_bytes(&self) -> Zeroizing<[u8; TOTP_SECRET_LEN]> {
        self.0.clone()
    }

    /// The `otpauth://` URI for the QR code shown on A. Contains the secret:
    /// show it, never log or store it.
    ///
    /// `issuer` and `account` are user-visible labels (e.g. the product name
    /// and the device name); they are percent-encoded here.
    pub fn otpauth_uri(&self, issuer: &str, account: &str) -> Zeroizing<String> {
        let issuer = percent_encode(issuer);
        let account = percent_encode(account);
        let secret = base32_no_pad(self.0.as_ref());
        Zeroizing::new(format!(
            "otpauth://totp/{issuer}:{account}?secret={}&issuer={issuer}\
             &algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD_S}",
            secret.as_str()
        ))
    }

    /// The 6-digit code for time step `step`, as a number (RFC 4226 §5.3).
    fn code_at(&self, step: u64) -> u32 {
        // HMAC accepts keys of any length, so this cannot fail.
        let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(self.0.as_ref())
            .expect("HMAC accepts keys of any length");
        mac.update(&step.to_be_bytes());
        let out = mac.finalize();
        let h = out.as_bytes();
        let offset = usize::from(h[h.len() - 1] & 0x0f);
        let binary = u32::from_be_bytes([h[offset], h[offset + 1], h[offset + 2], h[offset + 3]])
            & 0x7fff_ffff;
        binary % 1_000_000
    }
}

impl fmt::Debug for TotpSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TotpSecret([REDACTED])")
    }
}

/// Checks TOTP codes on A and prevents their reuse.
#[derive(Debug)]
pub struct TotpVerifier {
    secret: TotpSecret,
    last_used_step: Option<u64>,
}

impl TotpVerifier {
    /// `last_used_step` is the value persisted after the last accepted code
    /// (`None` if no code was ever accepted).
    pub fn new(secret: TotpSecret, last_used_step: Option<u64>) -> Self {
        Self {
            secret,
            last_used_step,
        }
    }

    /// The step to persist after a successful [`TotpVerifier::verify`].
    pub fn last_used_step(&self) -> Option<u64> {
        self.last_used_step
    }

    /// Verifies `code` at Unix time `now_s` (UTC seconds). Accepts the
    /// current step and one on either side, but never a step at or before
    /// the last accepted one. On success returns the accepted step, which is
    /// now the last used step.
    ///
    /// The three candidate steps are all computed and compared in constant
    /// time, so timing does not reveal which one matched.
    pub fn verify(&mut self, code: &str, now_s: u64) -> Result<u64> {
        let code = parse_code(code)?;
        let current = now_s / TOTP_PERIOD_S;
        // Steps that may still be used: strictly after the last used one.
        let min_step = self.last_used_step.map_or(0, |s| s.saturating_add(1));

        let mut accepted = 0u64;
        let mut found = subtle::Choice::from(0);
        for step in current.saturating_sub(SKEW_STEPS)..=current.saturating_add(SKEW_STEPS) {
            // Steps ascend, so if two steps share a code the later one is
            // recorded, which spends the most.
            let matches = self.secret.code_at(step).ct_eq(&code) & !min_step.ct_gt(&step);
            accepted = u64::conditional_select(&accepted, &step, matches);
            found |= matches;
        }
        if bool::from(found) {
            self.last_used_step = Some(accepted);
            Ok(accepted)
        } else {
            Err(CryptoError::TotpInvalid)
        }
    }
}

/// Parses exactly six ASCII digits. Callers strip spaces typed by the user.
fn parse_code(code: &str) -> Result<u32> {
    let bytes = code.as_bytes();
    if bytes.len() != TOTP_DIGITS || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(CryptoError::TotpInvalid);
    }
    Ok(bytes
        .iter()
        .fold(0u32, |acc, b| acc * 10 + u32::from(b - b'0')))
}

/// RFC 4648 base32 without padding (the `secret=` format of otpauth URIs).
fn base32_no_pad(data: &[u8]) -> Zeroizing<String> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Zeroizing::new(String::with_capacity(data.len().div_ceil(5) * 8));
    let mut buffer = 0u16;
    let mut bits = 0u8;
    for &byte in data {
        buffer = (buffer << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[usize::from((buffer >> bits) & 0x1f)]));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(
            ALPHABET[usize::from((buffer << (5 - bits)) & 0x1f)],
        ));
    }
    out
}

/// Percent-encodes everything except RFC 3986 unreserved characters.
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Number of recovery codes generated at TOTP setup.
pub const RECOVERY_CODE_COUNT: usize = 10;
/// Characters per recovery code, excluding the separator.
const RECOVERY_CODE_CHARS: usize = 10;
/// Same alphabet as temporary passwords: no 0/O, no 1/I (`security.md` §4.3).
const RECOVERY_ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
const RECOVERY_LABEL: &[u8] = b"rapport/v1/recovery-code";
const RECOVERY_KEY_LABEL: &[u8] = b"rapport/v1/recovery-code-key";
const RECOVERY_HASH_LEN: usize = 32;

/// The keyed hashes of the unused recovery codes, as A stores them. Not
/// secret by themselves, but store them with the TOTP secret.
#[derive(Clone)]
pub struct RecoveryCodeHashes(Vec<[u8; RECOVERY_HASH_LEN]>);

impl RecoveryCodeHashes {
    /// Generates [`RECOVERY_CODE_COUNT`] codes bound to `secret`. Returns the
    /// codes to show the user once (format `XXXXX-XXXXX`) and the hashes to
    /// store.
    pub fn generate(secret: &TotpSecret) -> Result<(Vec<Zeroizing<String>>, Self)> {
        let key = recovery_key(secret);
        let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
        let mut hashes = Vec::with_capacity(RECOVERY_CODE_COUNT);
        while codes.len() < RECOVERY_CODE_COUNT {
            let mut random = Zeroizing::new([0u8; RECOVERY_CODE_CHARS]);
            getrandom::fill(random.as_mut()).map_err(|_| CryptoError::Rng)?;
            // 32 divides 256, so masking keeps the distribution uniform.
            let mut chars = Zeroizing::new([0u8; RECOVERY_CODE_CHARS]);
            for (c, r) in chars.iter_mut().zip(random.iter()) {
                *c = RECOVERY_ALPHABET[usize::from(r & 0x1f)];
            }
            let hash = recovery_hash(&key, chars.as_ref());
            if hashes.contains(&hash) {
                continue;
            }
            hashes.push(hash);
            let mut code = Zeroizing::new(String::with_capacity(RECOVERY_CODE_CHARS + 1));
            for (i, c) in chars.iter().enumerate() {
                if i == RECOVERY_CODE_CHARS / 2 {
                    code.push('-');
                }
                code.push(char::from(*c));
            }
            codes.push(code);
        }
        Ok((codes, Self(hashes)))
    }

    /// Loads stored hashes (concatenated 32-byte values).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > RECOVERY_CODE_COUNT * RECOVERY_HASH_LEN {
            return Err(CryptoError::TooLong {
                what: "recovery code hashes",
                limit: RECOVERY_CODE_COUNT * RECOVERY_HASH_LEN,
                actual: bytes.len(),
            });
        }
        let (hashes, rest) = bytes.as_chunks::<RECOVERY_HASH_LEN>();
        if !rest.is_empty() {
            return Err(CryptoError::BadLength {
                what: "recovery code hashes",
                expected: bytes.len() - rest.len(),
                actual: bytes.len(),
            });
        }
        Ok(Self(hashes.to_vec()))
    }

    /// The bytes to store.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.concat()
    }

    /// How many codes are still unused.
    pub fn remaining(&self) -> usize {
        self.0.len()
    }

    /// Redeems a code: if it matches an unused one, removes it (persist the
    /// result before letting the session in) and succeeds. Case, spaces and
    /// dashes in the input are ignored. Every stored hash is compared in
    /// constant time. `secret` must be the TOTP secret the codes were
    /// generated with.
    pub fn redeem(&mut self, secret: &TotpSecret, input: &str) -> Result<()> {
        let mut chars = Zeroizing::new(Vec::with_capacity(RECOVERY_CODE_CHARS));
        for b in input.bytes() {
            if b == b'-' || b == b' ' {
                continue;
            }
            let b = b.to_ascii_uppercase();
            if !RECOVERY_ALPHABET.contains(&b) || chars.len() == RECOVERY_CODE_CHARS {
                return Err(CryptoError::RecoveryCodeInvalid);
            }
            chars.push(b);
        }
        if chars.len() != RECOVERY_CODE_CHARS {
            return Err(CryptoError::RecoveryCodeInvalid);
        }
        let hash = recovery_hash(&recovery_key(secret), &chars);
        let mut found = subtle::Choice::from(0);
        let mut index = 0u64;
        for (i, stored) in (0u64..).zip(self.0.iter()) {
            let eq = stored.ct_eq(&hash);
            index = u64::conditional_select(&index, &i, eq);
            found |= eq;
        }
        if bool::from(found) {
            // At most RECOVERY_CODE_COUNT entries, so the index fits.
            self.0
                .remove(usize::try_from(index).map_err(|_| CryptoError::RecoveryCodeInvalid)?);
            Ok(())
        } else {
            Err(CryptoError::RecoveryCodeInvalid)
        }
    }
}

impl fmt::Debug for RecoveryCodeHashes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RecoveryCodeHashes({} remaining)", self.0.len())
    }
}

/// `k_rc`: the recovery-code hashing key, derived from the TOTP secret.
fn recovery_key(secret: &TotpSecret) -> Zeroizing<[u8; 32]> {
    hmac_sha256(secret.0.as_ref(), &[RECOVERY_KEY_LABEL])
}

fn recovery_hash(key: &[u8; 32], chars: &[u8]) -> [u8; RECOVERY_HASH_LEN] {
    *hmac_sha256(key, &[RECOVERY_LABEL, chars])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 Appendix B SHA-1 seed: ASCII "12345678901234567890".
    fn rfc_secret() -> TotpSecret {
        TotpSecret::from_bytes(b"12345678901234567890").expect("20 bytes")
    }

    #[test]
    fn rfc6238_sha1_vectors() {
        // (time, 8-digit TOTP from RFC 6238 Appendix B); we use the last 6.
        let cases = [
            (59u64, 94287082u32),
            (1111111109, 7081804),
            (1111111111, 14050471),
            (1234567890, 89005924),
            (2000000000, 69279037),
            (20000000000, 65353130),
        ];
        let s = rfc_secret();
        for (t, eight) in cases {
            assert_eq!(s.code_at(t / TOTP_PERIOD_S), eight % 1_000_000, "t={t}");
        }
    }

    fn code(s: &TotpSecret, t: u64) -> String {
        format!("{:06}", s.code_at(t / TOTP_PERIOD_S))
    }

    #[test]
    fn accepts_current_and_adjacent_steps() -> Result<()> {
        let now: u64 = 1_700_000_000;
        for offset in [-30i64, 0, 30] {
            let mut v = TotpVerifier::new(rfc_secret(), None);
            let t = now.checked_add_signed(offset).expect("no overflow");
            let step = v.verify(&code(&rfc_secret(), t), now)?;
            assert_eq!(step, t / TOTP_PERIOD_S);
            assert_eq!(v.last_used_step(), Some(step));
        }
        Ok(())
    }

    #[test]
    fn rejects_codes_outside_the_window() {
        let now: u64 = 1_700_000_000;
        for offset in [-60i64, 60, -3600] {
            let mut v = TotpVerifier::new(rfc_secret(), None);
            let t = now.checked_add_signed(offset).expect("no overflow");
            assert_eq!(
                v.verify(&code(&rfc_secret(), t), now),
                Err(CryptoError::TotpInvalid),
                "offset {offset}"
            );
            assert_eq!(v.last_used_step(), None);
        }
    }

    #[test]
    fn a_code_is_accepted_only_once() -> Result<()> {
        let now = 1_700_000_000;
        let c = code(&rfc_secret(), now);
        let mut v = TotpVerifier::new(rfc_secret(), None);
        v.verify(&c, now)?;
        // Same code, same window: replay.
        assert_eq!(v.verify(&c, now + 5), Err(CryptoError::TotpInvalid));
        // The previous step's code is also spent once a later one was used.
        let previous = code(&rfc_secret(), now - 30);
        assert_eq!(v.verify(&previous, now), Err(CryptoError::TotpInvalid));
        // The state survives a restart.
        let mut restored = TotpVerifier::new(rfc_secret(), v.last_used_step());
        assert_eq!(restored.verify(&c, now), Err(CryptoError::TotpInvalid));
        // The next step's code is still fine.
        restored.verify(&code(&rfc_secret(), now + 30), now + 30)?;
        Ok(())
    }

    #[test]
    fn rejects_malformed_codes() {
        let mut v = TotpVerifier::new(rfc_secret(), None);
        for bad in [
            "",
            "12345",
            "1234567",
            "12345a",
            "12 345",
            "１２３４５６",
            "-12345",
        ] {
            assert_eq!(v.verify(bad, 59), Err(CryptoError::TotpInvalid), "{bad:?}");
        }
    }

    #[test]
    fn wrong_code_fails() {
        let now: u64 = 1_700_000_000;
        let right = rfc_secret().code_at(now / TOTP_PERIOD_S);
        let mut v = TotpVerifier::new(rfc_secret(), None);
        // Neither the code nor a near miss of it works in any window step.
        let wrong = format!("{:06}", (right + 1) % 1_000_000);
        let window: Vec<_> = (now / 30 - 1..=now / 30 + 1)
            .map(|s| rfc_secret().code_at(s))
            .collect();
        assert!(!window.contains(&((right + 1) % 1_000_000)));
        assert_eq!(v.verify(&wrong, now), Err(CryptoError::TotpInvalid));
    }

    #[test]
    fn handles_time_near_zero() -> Result<()> {
        let mut v = TotpVerifier::new(rfc_secret(), None);
        v.verify(&code(&rfc_secret(), 0), 0)?;
        assert_eq!(v.last_used_step(), Some(0));
        Ok(())
    }

    #[test]
    fn base32_matches_rfc4648() {
        // RFC 4648 §10 test vectors.
        for (input, expected) in [
            ("", ""),
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(base32_no_pad(input.as_bytes()).as_str(), expected);
        }
    }

    #[test]
    fn otpauth_uri_format() {
        let uri = rfc_secret().otpauth_uri("Rapport", "Home PC/卧室");
        assert_eq!(
            uri.as_str(),
            "otpauth://totp/Rapport:Home%20PC%2F%E5%8D%A7%E5%AE%A4\
             ?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Rapport\
             &algorithm=SHA1&digits=6&period=30"
        );
    }

    #[test]
    fn secret_debug_is_redacted() {
        assert_eq!(format!("{:?}", rfc_secret()), "TotpSecret([REDACTED])");
        let v = TotpVerifier::new(rfc_secret(), Some(3));
        assert!(!format!("{v:?}").contains("12345"));
    }

    #[test]
    fn recovery_codes_are_one_time() -> Result<()> {
        let (codes, mut hashes) = RecoveryCodeHashes::generate(&rfc_secret())?;
        assert_eq!(codes.len(), RECOVERY_CODE_COUNT);
        assert_eq!(hashes.remaining(), RECOVERY_CODE_COUNT);
        for c in &codes {
            assert_eq!(c.len(), 11);
            assert_eq!(c.as_bytes()[5], b'-');
        }

        // Lower case, spaces and a missing dash are accepted.
        let sloppy = codes[3].to_lowercase().replace('-', " ");
        hashes.redeem(&rfc_secret(), &sloppy)?;
        assert_eq!(hashes.remaining(), RECOVERY_CODE_COUNT - 1);
        assert_eq!(
            hashes.redeem(&rfc_secret(), &codes[3]),
            Err(CryptoError::RecoveryCodeInvalid)
        );

        // Survives storage; the others still work.
        let mut loaded = RecoveryCodeHashes::from_bytes(&hashes.to_bytes())?;
        assert_eq!(loaded.to_bytes(), hashes.to_bytes());
        for c in codes.iter().enumerate().filter(|(i, _)| *i != 3) {
            loaded.redeem(&rfc_secret(), c.1)?;
        }
        assert_eq!(loaded.remaining(), 0);
        Ok(())
    }

    #[test]
    fn recovery_rejects_bad_input() -> Result<()> {
        let (codes, mut hashes) = RecoveryCodeHashes::generate(&rfc_secret())?;
        let mut wrong = codes[0].to_string();
        // Change one character to another in the alphabet.
        let last = wrong.pop().expect("non-empty");
        wrong.push(if last == '2' { '3' } else { '2' });
        for bad in [
            wrong.as_str(),
            "",
            "ABCDE",
            "ABCDE-FGHJK-L",
            "0BCDE-FGHJK", // 0 is not in the alphabet
            "ÄBCDE-FGHJK",
        ] {
            assert_eq!(
                hashes.redeem(&rfc_secret(), bad),
                Err(CryptoError::RecoveryCodeInvalid),
                "{bad:?}"
            );
        }
        assert_eq!(hashes.remaining(), RECOVERY_CODE_COUNT);
        Ok(())
    }

    #[test]
    fn recovery_codes_need_the_totp_secret() -> Result<()> {
        // Hashes are keyed by the TOTP secret: with another secret (or after
        // the TOTP secret was reset) no code matches.
        let (codes, mut hashes) = RecoveryCodeHashes::generate(&rfc_secret())?;
        let other = TotpSecret::generate()?;
        assert_eq!(
            hashes.redeem(&other, &codes[0]),
            Err(CryptoError::RecoveryCodeInvalid)
        );
        // The keyed hash is not the plain SHA-256 of label and code.
        use sha2::{Digest, Sha256};
        let code = codes[0].replace('-', "");
        let mut plain = Sha256::new();
        plain.update(RECOVERY_LABEL);
        plain.update(code.as_bytes());
        let plain: [u8; 32] = plain.finalize().into();
        assert!(!hashes.to_bytes().chunks(32).any(|h| h == plain));
        hashes.redeem(&rfc_secret(), &codes[0])?;
        Ok(())
    }

    #[test]
    fn totp_secret_rejects_wrong_length() {
        assert!(matches!(
            TotpSecret::from_bytes(&[0u8; 19]),
            Err(CryptoError::BadLength { .. })
        ));
        assert!(TotpSecret::from_bytes(&[0u8; 21]).is_err());
    }

    #[test]
    fn recovery_hashes_reject_bad_storage() {
        assert!(RecoveryCodeHashes::from_bytes(&[0u8; 33]).is_err());
        assert!(RecoveryCodeHashes::from_bytes(&[0u8; 32 * 11]).is_err());
        assert!(RecoveryCodeHashes::from_bytes(&[]).is_ok());
    }
}
