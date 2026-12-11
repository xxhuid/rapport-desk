//! OPAQUE long-term password authentication (`docs/protocol.md` §6.3.1).
//!
//! - Suite: OPRF ristretto255, TripleDH (ristretto255 + SHA-512), KSF Argon2id
//!   with `m = 64 MiB, t = 3, p = 1` (`docs/security.md` §4.2).
//! - Registration runs entirely on A ([`PasswordRecord::register`]); A keeps
//!   only the OPAQUE server setup and the registration record.
//! - Login: C is the OPAQUE client ([`ControllerLogin`]), A the server
//!   ([`AgentLogin`]). `client_identifier` is `"rapport-controller"`,
//!   `server_identifier` is A's `agent_pk`, and `context` is `TH0`. KE1 and
//!   KE2 enter the transcript; KE3 does not. The 64-byte OPAQUE session key is
//!   `K` for [`SessionKeys::derive`].
//!
//! **Failure counting (A).** C learns whether the password was right as soon
//! as it processes KE2, so a wrong guess never has to send KE3. A must count
//! one failed attempt when KE1 arrives, before calling [`AgentLogin::start`]
//! (so a malformed KE1 counts too, and always before KE2 goes out), and
//! withdraw it only after KE3, TOTP and the controller proof have all passed
//! (`docs/protocol.md` §6.7, `docs/security.md` §4.4). Counting only on a bad KE3 would leave online
//! guessing unlimited.
//!
//! `opaque-ke` is built on the previous RustCrypto generation, which cannot
//! zeroize its hash states. Only bytes cross into and out of it: secrets we
//! hold (the password, the record, `K`) live in zeroizing buffers on our side,
//! and the library's own state types zeroize on drop. Intermediate values
//! inside the library (hash states, the OPRF output, the KSF output, its
//! Blake2b states inside `argon2`) and stack copies left by moves of its result
//! structs are a known residue. Never format `opaque-ke`'s `ServerSetup` with
//! `{:?}`: its derived `Debug` prints the private key and OPRF seed.

use std::fmt;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use opaque_ke::errors::{InternalError, ProtocolError};
use opaque_ke::generic_array::typenum::Unsigned;
use opaque_ke::generic_array::{ArrayLength, GenericArray};
use opaque_ke::ksf::Ksf;
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientLoginFinishResult,
    ClientRegistration, ClientRegistrationFinishParameters, CredentialFinalization,
    CredentialFinalizationLen, CredentialRequest, CredentialRequestLen, CredentialResponse,
    CredentialResponseLen, Identifiers, Ristretto255, ServerLogin, ServerLoginParameters,
    ServerRegistration, ServerRegistrationLen, ServerSetup, TripleDh,
};
use rand_core_v06::OsRng;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CryptoError, Result};
use crate::identity::PublicKey;
use crate::schedule::SessionKeys;
use crate::transcript::{Transcript, TranscriptHash};

/// `client_identifier`: fixed, because registration is not tied to one
/// controller.
const CLIENT_IDENTIFIER: &[u8] = b"rapport-controller";
/// OPAQUE `credential_identifier`, which seeds the per-user OPRF key. A has
/// exactly one password, so it is a constant.
const CREDENTIAL_IDENTIFIER: &[u8] = b"rapport/v1/opaque-credential";
/// OPAQUE `context` of [`PasswordRecord::verify_locally`]: never a
/// transcript hash, so a local check can never stand in for a login.
const LOCAL_CHECK_CONTEXT: &[u8] = b"rapport/v1/local-password-check";

/// Argon2id parameters (`docs/security.md` §4.2): 64 MiB, 3 passes, 1 lane.
pub const ARGON2_M_COST_KIB: u32 = 64 * 1024;
pub const ARGON2_T_COST: u32 = 3;
pub const ARGON2_P_COST: u32 = 1;

/// Longest accepted password in bytes. Strength rules (length, zxcvbn) are
/// enforced where the password is set, not here.
pub const MAX_PASSWORD_LEN: usize = 1024;

/// Serialized sizes of the three login messages.
pub const KE1_LEN: usize = <CredentialRequestLen<Suite> as Unsigned>::USIZE;
pub const KE2_LEN: usize = <CredentialResponseLen<Suite> as Unsigned>::USIZE;
pub const KE3_LEN: usize = <CredentialFinalizationLen<Suite> as Unsigned>::USIZE;

/// Version of the [`PasswordRecord`] encoding:
/// `version (1) ‖ agent_pk (32) ‖ ServerSetup ‖ ServerRegistration`.
/// A record of another version is rejected, so a future change of suite or
/// KSF parameters means setting the password again on A.
const RECORD_VERSION: u8 = 1;
const AGENT_PK_LEN: usize = 32;
/// `ServerSetup` = OPRF seed (64) ‖ server private key (32) ‖ dummy public
/// key (32). `opaque-ke` does not export its length type; `register` checks it.
const SETUP_LEN: usize = 128;
const REGISTRATION_LEN: usize = <ServerRegistrationLen<Suite> as Unsigned>::USIZE;
/// Serialized size of a [`PasswordRecord`].
pub const RECORD_LEN: usize = 1 + AGENT_PK_LEN + SETUP_LEN + REGISTRATION_LEN;

/// The OPAQUE cipher suite of protocol v1.
pub struct Suite;

impl CipherSuite for Suite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, sha2_v010::Sha512>;
    type Ksf = RapportKsf;
}

/// Argon2id with the protocol's parameters. `opaque-ke`'s own Argon2 KSF uses
/// the library defaults and leaves its memory blocks behind; this one wipes
/// them.
#[derive(Default)]
pub struct RapportKsf;

impl Ksf for RapportKsf {
    fn hash<L: ArrayLength<u8>>(
        &self,
        input: GenericArray<u8, L>,
    ) -> std::result::Result<GenericArray<u8, L>, InternalError> {
        let params = Params::new(ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST, None)
            .map_err(|_| InternalError::KsfError)?;
        let mut blocks = Zeroizing::new(vec![Block::default(); params.block_count()]);
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut output = GenericArray::default();
        // RFC 9807 runs the KSF on the OPRF output, which is already unique
        // per password and server, so the salt is a fixed all-zero value (as
        // in `opaque-ke`'s own Argon2 KSF).
        let result = argon2.hash_password_into_with_memory(
            &input,
            &[0; argon2::RECOMMENDED_SALT_LEN],
            &mut output,
            blocks.as_mut_slice(),
        );
        let mut input = input;
        input.as_mut_slice().zeroize();
        result.map_err(|_| InternalError::KsfError)?;
        Ok(output)
    }
}

fn identifiers(agent_pk: &[u8; 32]) -> Identifiers<'_> {
    Identifiers {
        client: Some(CLIENT_IDENTIFIER),
        server: Some(agent_pk),
    }
}

fn check_password(password: &[u8]) -> Result<()> {
    if password.is_empty() {
        return Err(CryptoError::BadLength {
            what: "password",
            expected: 1,
            actual: 0,
        });
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(CryptoError::TooLong {
            what: "password",
            limit: MAX_PASSWORD_LEN,
            actual: password.len(),
        });
    }
    Ok(())
}

/// `opaque-ke`'s deserializers ignore trailing bytes; require the exact size.
fn check_len(what: &'static str, bytes: &[u8], expected: usize) -> Result<()> {
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(CryptoError::BadLength {
            what,
            expected,
            actual: bytes.len(),
        })
    }
}

/// Copies an OPAQUE session key into a zeroizing buffer and wipes the source.
fn take_session_key(key: &mut GenericArray<u8, impl ArrayLength<u8>>) -> Zeroizing<Vec<u8>> {
    let out = Zeroizing::new(key.as_slice().to_vec());
    key.as_mut_slice().zeroize();
    out
}

/// A's stored password verifier: the device key it was made for, the OPAQUE
/// server setup (including its private key) and the registration record.
/// Secret: store it like the device key, never log it. `Debug` is redacted.
pub struct PasswordRecord(Zeroizing<Vec<u8>>);

impl PasswordRecord {
    /// Registers `password` locally on A (client and server run in this
    /// process). The password never leaves this call.
    pub fn register(password: &[u8], agent_pk: &PublicKey) -> Result<Self> {
        check_password(password)?;
        let agent_pk = agent_pk.to_bytes();
        let mut rng = OsRng;
        let setup = ServerSetup::<Suite>::new(&mut rng);

        let start = ClientRegistration::<Suite>::start(&mut rng, password)
            .map_err(|_| CryptoError::Opaque)?;
        let response =
            ServerRegistration::<Suite>::start(&setup, start.message, CREDENTIAL_IDENTIFIER)
                .map_err(|_| CryptoError::Opaque)?;
        let finish = start
            .state
            .finish(
                &mut rng,
                password,
                response.message,
                ClientRegistrationFinishParameters::new(identifiers(&agent_pk), None),
            )
            .map_err(|_| CryptoError::Opaque)?;
        let mut export_key = finish.export_key;
        export_key.as_mut_slice().zeroize();
        let registration = ServerRegistration::<Suite>::finish(finish.message);

        let mut bytes = Zeroizing::new(Vec::with_capacity(RECORD_LEN));
        bytes.push(RECORD_VERSION);
        bytes.extend_from_slice(&agent_pk);
        let mut setup_bytes = setup.serialize();
        bytes.extend_from_slice(&setup_bytes);
        setup_bytes.as_mut_slice().zeroize();
        let mut registration_bytes = registration.serialize();
        bytes.extend_from_slice(&registration_bytes);
        registration_bytes.as_mut_slice().zeroize();
        if bytes.len() != RECORD_LEN {
            return Err(CryptoError::Opaque);
        }
        Ok(Self(bytes))
    }

    /// Loads a record saved with [`PasswordRecord::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        check_len("password record", bytes, RECORD_LEN)?;
        let record = Self(Zeroizing::new(bytes.to_vec()));
        record.parts()?;
        Ok(record)
    }

    /// The bytes to store (secret).
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        self.0.clone()
    }

    /// Whether this record was made for `agent_pk`. If not (the device key
    /// changed), the password must be set again on this device.
    pub fn is_for(&self, agent_pk: &PublicKey) -> bool {
        self.0.get(1..1 + AGENT_PK_LEN) == Some(agent_pk.to_bytes().as_slice())
    }

    /// Whether `password` is the one this record was made with: a complete
    /// OPAQUE login with both sides in this process (A's settings page asks
    /// for the current password before changes; design 2.7 §3). Takes as
    /// long as a login (Argon2id). `Ok(false)` for a wrong password;
    /// `Err` for a record that is not for `agent_pk` or is corrupt.
    pub fn verify_locally(&self, password: &[u8], agent_pk: &PublicKey) -> Result<bool> {
        if check_password(password).is_err() {
            return Ok(false);
        }
        if !self.is_for(agent_pk) {
            return Err(CryptoError::RecordKeyMismatch);
        }
        let (setup, registration) = self.parts()?;
        let agent_pk = agent_pk.to_bytes();
        let mut rng = OsRng;
        let client =
            ClientLogin::<Suite>::start(&mut rng, password).map_err(|_| CryptoError::Opaque)?;
        let server = ServerLogin::start(
            &mut rng,
            &setup,
            Some(registration),
            client.message,
            CREDENTIAL_IDENTIFIER,
            ServerLoginParameters {
                context: Some(LOCAL_CHECK_CONTEXT),
                identifiers: identifiers(&agent_pk),
            },
        )
        .map_err(|_| CryptoError::Opaque)?;
        let finished = client.state.finish(
            &mut rng,
            password,
            server.message,
            ClientLoginFinishParameters::new(
                Some(LOCAL_CHECK_CONTEXT),
                identifiers(&agent_pk),
                None,
            ),
        );
        let Ok(ClientLoginFinishResult {
            message,
            mut session_key,
            mut export_key,
            ..
        }) = finished
        else {
            return Ok(false);
        };
        export_key.as_mut_slice().zeroize();
        session_key.as_mut_slice().zeroize();
        let confirmed = server.state.finish(
            message,
            ServerLoginParameters {
                context: Some(LOCAL_CHECK_CONTEXT),
                identifiers: identifiers(&agent_pk),
            },
        );
        match confirmed {
            Ok(mut r) => {
                r.session_key.as_mut_slice().zeroize();
                Ok(true)
            }
            Err(_) => Ok(false),
        }
    }

    fn parts(&self) -> Result<(ServerSetup<Suite>, ServerRegistration<Suite>)> {
        let (version, rest) = self.0.split_first().ok_or(CryptoError::MalformedRecord)?;
        if *version != RECORD_VERSION || rest.len() != AGENT_PK_LEN + SETUP_LEN + REGISTRATION_LEN {
            return Err(CryptoError::MalformedRecord);
        }
        let (setup, registration) = rest[AGENT_PK_LEN..].split_at(SETUP_LEN);
        let setup =
            ServerSetup::<Suite>::deserialize(setup).map_err(|_| CryptoError::MalformedRecord)?;
        let registration = ServerRegistration::<Suite>::deserialize(registration)
            .map_err(|_| CryptoError::MalformedRecord)?;
        Ok((setup, registration))
    }
}

impl fmt::Debug for PasswordRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PasswordRecord([REDACTED])")
    }
}

/// C's side of an OPAQUE login, between sending KE1 and receiving KE2.
pub struct ControllerLogin {
    state: ClientLogin<Suite>,
    th0: TranscriptHash,
    transcript: Transcript,
}

impl ControllerLogin {
    /// Starts a login. `transcript` must be at `TH0` (nothing absorbed yet).
    /// Returns the state and the `opaque_ke1` bytes to send; KE1 is already
    /// in the transcript.
    pub fn start(password: &[u8], transcript: Transcript) -> Result<(Self, Vec<u8>)> {
        check_password(password)?;
        transcript.require_th0()?;
        let start =
            ClientLogin::<Suite>::start(&mut OsRng, password).map_err(|_| CryptoError::Opaque)?;
        let ke1 = start.message.serialize().to_vec();
        let th0 = transcript.hash();
        let mut transcript = transcript;
        transcript.absorb(&ke1)?;
        Ok((
            Self {
                state: start.state,
                th0,
                transcript,
            },
            ke1,
        ))
    }

    /// Processes A's `opaque_ke2`. On success returns the `opaque_ke3` bytes
    /// to send and the session keys. A wrong password, a different
    /// `agent_pk`, a tampered KE2 or a different `TH0` all give
    /// [`CryptoError::AuthFailed`].
    pub fn finish(
        self,
        password: &[u8],
        agent_pk: &PublicKey,
        ke2: &[u8],
    ) -> Result<(Vec<u8>, SessionKeys)> {
        check_password(password)?;
        check_len("OPAQUE KE2", ke2, KE2_LEN)?;
        let response = CredentialResponse::<Suite>::deserialize(ke2)
            .map_err(|_| CryptoError::MalformedMessage("OPAQUE KE2"))?;
        let mut transcript = self.transcript;
        transcript.absorb(ke2)?;

        let agent_pk = agent_pk.to_bytes();
        let ClientLoginFinishResult {
            message,
            mut session_key,
            mut export_key,
            ..
        } = self
            .state
            .finish(
                &mut OsRng,
                password,
                response,
                ClientLoginFinishParameters::new(
                    Some(self.th0.as_bytes()),
                    identifiers(&agent_pk),
                    None,
                ),
            )
            .map_err(login_error)?;
        export_key.as_mut_slice().zeroize();
        let k = take_session_key(&mut session_key);
        let keys = SessionKeys::derive(&k, &transcript)?;
        Ok((message.serialize().to_vec(), keys))
    }
}

impl fmt::Debug for ControllerLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ControllerLogin([REDACTED])")
    }
}

/// A's side of an OPAQUE login, between sending KE2 and receiving KE3.
pub struct AgentLogin {
    state: ServerLogin<Suite>,
    th0: TranscriptHash,
    transcript: Transcript,
    agent_pk: [u8; 32],
}

impl AgentLogin {
    /// Answers C's `opaque_ke1`. `transcript` must be at `TH0`. Returns the
    /// state and the `opaque_ke2` bytes to send; KE1 and KE2 are already in
    /// the transcript.
    ///
    /// **Count one failed attempt before calling this** (see the module docs);
    /// withdraw it only when the whole authentication has succeeded.
    ///
    /// Errors: anything caused by the peer's message is
    /// [`CryptoError::AuthFailed`]. [`CryptoError::RecordKeyMismatch`],
    /// [`CryptoError::MalformedRecord`], [`CryptoError::TranscriptNotAtStart`]
    /// and [`CryptoError::Rng`] are local faults; still answer the peer with
    /// `Hangup{AUTH_FAILED}` only.
    pub fn start(
        record: &PasswordRecord,
        agent_pk: &PublicKey,
        transcript: Transcript,
        ke1: &[u8],
    ) -> Result<(Self, Vec<u8>)> {
        transcript.require_th0()?;
        if !record.is_for(agent_pk) {
            return Err(CryptoError::RecordKeyMismatch);
        }
        let (setup, registration) = record.parts()?;
        check_len("OPAQUE KE1", ke1, KE1_LEN).map_err(|_| CryptoError::AuthFailed)?;
        let request =
            CredentialRequest::<Suite>::deserialize(ke1).map_err(|_| CryptoError::AuthFailed)?;
        let th0 = transcript.hash();
        let agent_pk = agent_pk.to_bytes();
        let start = ServerLogin::start(
            &mut OsRng,
            &setup,
            Some(registration),
            request,
            CREDENTIAL_IDENTIFIER,
            ServerLoginParameters {
                context: Some(th0.as_bytes()),
                identifiers: identifiers(&agent_pk),
            },
        )
        .map_err(login_error)?;
        let ke2 = start.message.serialize().to_vec();
        let mut transcript = transcript;
        transcript.absorb(ke1)?;
        transcript.absorb(&ke2)?;
        Ok((
            Self {
                state: start.state,
                th0,
                transcript,
                agent_pk,
            },
            ke2,
        ))
    }

    /// Checks C's `opaque_ke3` and returns the session keys. Every error is
    /// [`CryptoError::AuthFailed`] and the attempt stays counted as failed.
    pub fn finish(self, ke3: &[u8]) -> Result<SessionKeys> {
        check_len("OPAQUE KE3", ke3, KE3_LEN).map_err(|_| CryptoError::AuthFailed)?;
        let finalization = CredentialFinalization::<Suite>::deserialize(ke3)
            .map_err(|_| CryptoError::AuthFailed)?;
        let result = self
            .state
            .finish(
                finalization,
                ServerLoginParameters {
                    context: Some(self.th0.as_bytes()),
                    identifiers: identifiers(&self.agent_pk),
                },
            )
            .map_err(login_error)?;
        let mut session_key = result.session_key;
        let k = take_session_key(&mut session_key);
        SessionKeys::derive(&k, &self.transcript)
    }
}

impl fmt::Debug for AgentLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AgentLogin([REDACTED])")
    }
}

/// Maps a login failure. Every cause looks the same: the peer learns nothing
/// about why.
fn login_error(_: ProtocolError) -> CryptoError {
    CryptoError::AuthFailed
}

#[cfg(test)]
mod local_check_tests {
    use super::*;
    use crate::identity::IdentityKey;

    #[test]
    fn verify_locally_accepts_only_the_right_password_and_key() {
        let pk = IdentityKey::from_secret_bytes(&[7u8; 32])
            .unwrap()
            .public_key();
        let other = IdentityKey::from_secret_bytes(&[8u8; 32])
            .unwrap()
            .public_key();
        let record = PasswordRecord::register(b"correct horse battery staple", &pk).unwrap();
        assert!(
            record
                .verify_locally(b"correct horse battery staple", &pk)
                .unwrap()
        );
        assert!(
            !record
                .verify_locally(b"correct horse battery stapl", &pk)
                .unwrap()
        );
        assert!(!record.verify_locally(b"", &pk).unwrap());
        assert!(matches!(
            record.verify_locally(b"correct horse battery staple", &other),
            Err(CryptoError::RecordKeyMismatch)
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::IdentityKey;
    use crate::schedule::Role;
    use crate::session_id::SessionId;

    const PASSWORD: &[u8] = b"correct horse battery staple";

    fn agent() -> PublicKey {
        IdentityKey::from_secret_bytes(&[7u8; 32])
            .expect("32 bytes")
            .public_key()
    }

    fn other_agent() -> PublicKey {
        IdentityKey::from_secret_bytes(&[8u8; 32])
            .expect("32 bytes")
            .public_key()
    }

    fn th0(tag: &[u8]) -> Transcript {
        let sid = SessionId::from_bytes(&[5u8; 16]).expect("16 bytes");
        Transcript::new(&sid, tag, b"accept").expect("short input")
    }

    struct Run {
        ke2: Vec<u8>,
        ke3: Result<Vec<u8>>,
        c_keys: Option<SessionKeys>,
        a_keys: Option<Result<SessionKeys>>,
    }

    /// Runs one login. `c_th` / `a_th` let a test give the sides different
    /// `TH0`s; `tamper_ke2` flips a byte of KE2 in transit.
    fn login(
        record: &PasswordRecord,
        password: &[u8],
        c_agent: &PublicKey,
        c_th: Transcript,
        a_th: Transcript,
        tamper_ke2: Option<usize>,
    ) -> Result<Run> {
        let (c, ke1) = ControllerLogin::start(password, c_th)?;
        let (a, mut ke2) = AgentLogin::start(record, &agent(), a_th, &ke1)?;
        if let Some(i) = tamper_ke2 {
            ke2[i] ^= 1;
        }
        match c.finish(password, c_agent, &ke2) {
            Ok((ke3, c_keys)) => {
                let a_keys = a.finish(&ke3);
                Ok(Run {
                    ke2,
                    ke3: Ok(ke3),
                    c_keys: Some(c_keys),
                    a_keys: Some(a_keys),
                })
            }
            Err(e) => Ok(Run {
                ke2,
                ke3: Err(e),
                c_keys: None,
                a_keys: None,
            }),
        }
    }

    #[test]
    fn ksf_is_argon2id_with_protocol_parameters() {
        // Independent reference: Python `cryptography`'s Argon2id with
        // salt = 16 zero bytes, t = 3, p = 1, m = 65536 KiB, 64-byte output,
        // over the input bytes 0..64.
        let input: GenericArray<u8, opaque_ke::generic_array::typenum::U64> =
            GenericArray::from_exact_iter(0u8..64).expect("64 bytes");
        let out = RapportKsf.hash(input).expect("argon2 runs");
        assert_eq!(
            out.as_slice(),
            [
                0x97, 0x07, 0x6a, 0xc1, 0xd2, 0xe2, 0x9b, 0x8f, 0x16, 0xf2, 0xaf, 0x33, 0x8d, 0x9f,
                0x0e, 0x63, 0xa0, 0xd0, 0x78, 0xc2, 0xb3, 0xcc, 0xe1, 0x20, 0x24, 0xbc, 0x7e, 0xcd,
                0xd3, 0xcb, 0xc2, 0xd4, 0xb4, 0xdc, 0xb5, 0x3d, 0xe5, 0x61, 0xc2, 0x57, 0x00, 0x4d,
                0xc2, 0xd7, 0x56, 0xcd, 0x8a, 0xbc, 0xac, 0x4e, 0xfc, 0x7b, 0x76, 0x4b, 0x38, 0x5f,
                0xd8, 0xf6, 0x24, 0xd7, 0xaa, 0x44, 0x7a, 0x22,
            ]
        );
    }

    #[test]
    fn message_sizes() {
        assert_eq!(KE1_LEN, 96);
        assert_eq!(KE2_LEN, 320);
        assert_eq!(KE3_LEN, 64);
    }

    #[test]
    fn login_succeeds_and_both_sides_agree() -> Result<()> {
        let record = PasswordRecord::register(PASSWORD, &agent())?;
        let run = login(&record, PASSWORD, &agent(), th0(b"r"), th0(b"r"), None)?;
        assert_eq!(run.ke2.len(), KE2_LEN);
        let c = run.c_keys.expect("controller finished");
        let a = run.a_keys.expect("agent ran")?;
        assert_eq!(c.transcript_hash(), a.transcript_hash());
        a.verify_confirmation(Role::Controller, &c.confirmation(Role::Controller))?;
        c.verify_confirmation(Role::Agent, &a.confirmation(Role::Agent))?;
        assert_eq!(*c.exporter_key(), *a.exporter_key());

        // The keys are bound to TH after KE1 and KE2, not TH0.
        assert_ne!(c.transcript_hash(), th0(b"r").hash());
        Ok(())
    }

    #[test]
    fn wrong_password_fails_on_the_controller() -> Result<()> {
        let record = PasswordRecord::register(PASSWORD, &agent())?;
        let run = login(
            &record,
            b"wrong password!!",
            &agent(),
            th0(b"r"),
            th0(b"r"),
            None,
        )?;
        assert_eq!(run.ke3.map(|_| ()), Err(CryptoError::AuthFailed));
        Ok(())
    }

    #[test]
    fn different_agent_key_fails() -> Result<()> {
        // C expects another agent_pk (e.g. the signaling server routed it to
        // a different device that holds a record for the same password).
        let record = PasswordRecord::register(PASSWORD, &agent())?;
        let run = login(
            &record,
            PASSWORD,
            &other_agent(),
            th0(b"r"),
            th0(b"r"),
            None,
        )?;
        assert_eq!(run.ke3.map(|_| ()), Err(CryptoError::AuthFailed));
        Ok(())
    }

    #[test]
    fn different_th0_fails() -> Result<()> {
        // A man in the middle that changed ConnectRequest/ConnectAccept makes
        // the two TH0s differ: the context check fails on C.
        let record = PasswordRecord::register(PASSWORD, &agent())?;
        let run = login(&record, PASSWORD, &agent(), th0(b"r"), th0(b"x"), None)?;
        assert_eq!(run.ke3.map(|_| ()), Err(CryptoError::AuthFailed));
        Ok(())
    }

    #[test]
    fn tampered_ke2_fails() -> Result<()> {
        let record = PasswordRecord::register(PASSWORD, &agent())?;
        for i in [0, 40, 100, 200, 260, KE2_LEN - 1] {
            let run = login(&record, PASSWORD, &agent(), th0(b"r"), th0(b"r"), Some(i))?;
            assert!(run.ke3.is_err(), "byte {i}");
        }
        Ok(())
    }

    #[test]
    fn tampered_or_replayed_ke3_fails() -> Result<()> {
        let record = PasswordRecord::register(PASSWORD, &agent())?;
        let (c, ke1) = ControllerLogin::start(PASSWORD, th0(b"r"))?;
        let (a, ke2) = AgentLogin::start(&record, &agent(), th0(b"r"), &ke1)?;
        let (ke3, _) = c.finish(PASSWORD, &agent(), &ke2)?;

        let mut flipped = ke3.clone();
        flipped[10] ^= 1;
        assert_eq!(a.finish(&flipped).map(|_| ()), Err(CryptoError::AuthFailed));

        // KE3 from one login is useless in a fresh one with the same TH0.
        let (a2, _) = AgentLogin::start(&record, &agent(), th0(b"r"), &ke1)?;
        assert_eq!(a2.finish(&ke3).map(|_| ()), Err(CryptoError::AuthFailed));
        Ok(())
    }

    #[test]
    fn wrong_lengths_are_rejected_before_parsing() -> Result<()> {
        let record = PasswordRecord::register(PASSWORD, &agent())?;
        let (c, mut ke1) = ControllerLogin::start(PASSWORD, th0(b"r"))?;
        ke1.push(0);
        // A reports every peer-caused error as AuthFailed.
        assert_eq!(
            AgentLogin::start(&record, &agent(), th0(b"r"), &ke1).map(|_| ()),
            Err(CryptoError::AuthFailed)
        );
        ke1.pop();
        let (a, mut ke2) = AgentLogin::start(&record, &agent(), th0(b"r"), &ke1)?;
        ke2.pop();
        assert!(matches!(
            c.finish(PASSWORD, &agent(), &ke2),
            Err(CryptoError::BadLength { .. })
        ));
        assert_eq!(
            a.finish(&[0u8; KE3_LEN + 1]).map(|_| ()),
            Err(CryptoError::AuthFailed)
        );
        Ok(())
    }

    #[test]
    fn garbage_ke1_is_an_auth_failure() -> Result<()> {
        let record = PasswordRecord::register(PASSWORD, &agent())?;
        // 0xff.. is not a valid ristretto255 encoding.
        assert_eq!(
            AgentLogin::start(&record, &agent(), th0(b"r"), &[0xffu8; KE1_LEN]).map(|_| ()),
            Err(CryptoError::AuthFailed)
        );
        Ok(())
    }

    #[test]
    fn substituted_ke1_fails() -> Result<()> {
        // Replace C's blinded element with a valid one from another login: A
        // answers, but C cannot finish.
        let record = PasswordRecord::register(PASSWORD, &agent())?;
        let (c, ke1) = ControllerLogin::start(PASSWORD, th0(b"r"))?;
        let (_, other) = ControllerLogin::start(PASSWORD, th0(b"r"))?;
        let mut mixed = other[..32].to_vec();
        mixed.extend_from_slice(&ke1[32..]);
        let (_, ke2) = AgentLogin::start(&record, &agent(), th0(b"r"), &mixed)?;
        assert_eq!(
            c.finish(PASSWORD, &agent(), &ke2).map(|_| ()),
            Err(CryptoError::AuthFailed)
        );
        Ok(())
    }

    #[test]
    fn transcript_must_be_at_th0() -> Result<()> {
        let record = PasswordRecord::register(PASSWORD, &agent())?;
        let mut moved = th0(b"r");
        moved.absorb(b"something")?;
        assert_eq!(
            ControllerLogin::start(PASSWORD, moved.clone()).map(|_| ()),
            Err(CryptoError::TranscriptNotAtStart)
        );
        let (_, ke1) = ControllerLogin::start(PASSWORD, th0(b"r"))?;
        assert_eq!(
            AgentLogin::start(&record, &agent(), moved, &ke1).map(|_| ()),
            Err(CryptoError::TranscriptNotAtStart)
        );
        Ok(())
    }

    #[test]
    fn record_for_another_device_key_is_a_local_error() -> Result<()> {
        // The device key changed after the password was set.
        let record = PasswordRecord::register(PASSWORD, &agent())?;
        assert!(record.is_for(&agent()));
        assert!(!record.is_for(&other_agent()));
        let (_, ke1) = ControllerLogin::start(PASSWORD, th0(b"r"))?;
        assert_eq!(
            AgentLogin::start(&record, &other_agent(), th0(b"r"), &ke1).map(|_| ()),
            Err(CryptoError::RecordKeyMismatch)
        );
        Ok(())
    }

    #[test]
    fn record_round_trips_and_rejects_corruption() -> Result<()> {
        let record = PasswordRecord::register(PASSWORD, &agent())?;
        let bytes = record.to_bytes();
        assert_eq!(bytes.len(), RECORD_LEN);
        let loaded = PasswordRecord::from_bytes(&bytes)?;
        let run = login(&loaded, PASSWORD, &agent(), th0(b"r"), th0(b"r"), None)?;
        assert!(run.a_keys.expect("agent ran").is_ok());

        let mut wrong_version = bytes.to_vec();
        wrong_version[0] = 2;
        assert_eq!(
            PasswordRecord::from_bytes(&wrong_version).map(|_| ()),
            Err(CryptoError::MalformedRecord)
        );
        assert!(matches!(
            PasswordRecord::from_bytes(&bytes[..RECORD_LEN - 1]),
            Err(CryptoError::BadLength { .. })
        ));

        // A flipped byte in the server setup or the registration record must
        // never let a login succeed.
        for i in [
            1 + AGENT_PK_LEN + 10,
            1 + AGENT_PK_LEN + 70,
            RECORD_LEN - 40,
            RECORD_LEN - 1,
        ] {
            let mut corrupt = bytes.to_vec();
            corrupt[i] ^= 1;
            let Ok(corrupt) = PasswordRecord::from_bytes(&corrupt) else {
                continue;
            };
            let run = login(&corrupt, PASSWORD, &agent(), th0(b"r"), th0(b"r"), None);
            let ok = matches!(
                run,
                Ok(Run {
                    a_keys: Some(Ok(_)),
                    ..
                })
            );
            assert!(!ok, "byte {i}");
        }
        Ok(())
    }

    #[test]
    fn each_registration_is_independent() -> Result<()> {
        // Setting the same password again yields a new server key and OPRF
        // seed, so nothing in an old record carries over.
        let a = PasswordRecord::register(PASSWORD, &agent())?;
        let b = PasswordRecord::register(PASSWORD, &agent())?;
        assert_ne!(*a.to_bytes(), *b.to_bytes());
        Ok(())
    }

    #[test]
    fn password_limits() {
        assert!(matches!(
            PasswordRecord::register(b"", &agent()),
            Err(CryptoError::BadLength { .. })
        ));
        assert!(matches!(
            ControllerLogin::start(&[b'a'; MAX_PASSWORD_LEN + 1], th0(b"r")),
            Err(CryptoError::TooLong { .. })
        ));
    }

    #[test]
    fn debug_is_redacted() -> Result<()> {
        let record = PasswordRecord::register(PASSWORD, &agent())?;
        assert_eq!(format!("{record:?}"), "PasswordRecord([REDACTED])");
        let (c, _) = ControllerLogin::start(PASSWORD, th0(b"r"))?;
        assert_eq!(format!("{c:?}"), "ControllerLogin([REDACTED])");
        let (_, ke1) = ControllerLogin::start(PASSWORD, th0(b"r"))?;
        let (a, _) = AgentLogin::start(&record, &agent(), th0(b"r"), &ke1)?;
        assert_eq!(format!("{a:?}"), "AgentLogin([REDACTED])");
        Ok(())
    }
}
