//! Invite codes on the server side (ADR 0004 part 1): what a `Register`
//! needs, and creating codes for the admin command. Only SHA-256 hashes are
//! stored; a code is never logged.

use rapport_protocol::invite::{InviteCode, LEN};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::config::RegistrationMode;
use crate::store::{Admission, InviteGiven};

/// SHA-256 of the canonical code.
pub fn hash(code: &InviteCode) -> [u8; 32] {
    Sha256::digest(code.as_str().as_bytes()).into()
}

/// What `Register.invite_code` amounts to under `mode`. In open mode the
/// field is ignored.
pub fn admission(mode: RegistrationMode, raw: &str) -> Admission {
    match mode {
        RegistrationMode::Open => Admission::Open,
        RegistrationMode::Invite if raw.is_empty() => Admission::Invite(InviteGiven::None),
        RegistrationMode::Invite => match InviteCode::parse(raw) {
            Some(code) => Admission::Invite(InviteGiven::Hash(Zeroizing::new(hash(&code)))),
            None => Admission::Invite(InviteGiven::Malformed),
        },
    }
}

/// A fresh random code (80 bits).
pub fn generate() -> Result<InviteCode, getrandom::Error> {
    let mut random = Zeroizing::new([0u8; LEN]);
    getrandom::fill(random.as_mut())?;
    Ok(InviteCode::from_random(&random))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_mode_ignores_the_field() {
        assert_eq!(admission(RegistrationMode::Open, ""), Admission::Open);
        assert_eq!(admission(RegistrationMode::Open, "junk"), Admission::Open);
    }

    #[test]
    fn invite_mode_hashes_the_canonical_form() {
        let a = admission(RegistrationMode::Invite, "abcd-efgh-2345-6789");
        let b = admission(RegistrationMode::Invite, "ABCDEFGH23456789");
        assert_eq!(a, b);
        assert!(matches!(a, Admission::Invite(InviteGiven::Hash(_))));
        assert_eq!(
            admission(RegistrationMode::Invite, ""),
            Admission::Invite(InviteGiven::None)
        );
        assert_eq!(
            admission(RegistrationMode::Invite, "ABCD"),
            Admission::Invite(InviteGiven::Malformed)
        );
    }

    #[test]
    fn generated_codes_differ_and_parse() {
        let a = generate().expect("rng");
        let b = generate().expect("rng");
        assert_ne!(a, b);
        assert_eq!(InviteCode::parse(&a.display()), Some(a));
    }
}
