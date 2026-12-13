//! Unattended settings on this computer (`docs/stage2-unattended-design.md`):
//! the long-term password, TOTP and recovery codes, and an invite code for
//! the first registration, changed from the settings page of the local
//! `rapport-client` over the IPC.
//!
//! * The IPC already checked direction and tier (local-confirm: the client
//!   runs in this agent's Windows session) before a request gets here.
//! * Changes need the current password, checked by a local OPAQUE login;
//!   five wrong ones lock the settings for 15 minutes, persisted in
//!   `settings.toml` so a restart does not reset it (design §3). An
//!   elevated client may set a new password without it (forgotten
//!   password, design §4).
//! * Every operation runs on a blocking thread (Argon2id takes a moment)
//!   under one lock, so two clients cannot interleave changes.
//! * Secrets (passwords, the TOTP secret, recovery codes) stay in
//!   `Zeroizing` buffers here and are never logged; errors carry codes only.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use rapport_crypto::password::{self, Rejection};
use rapport_crypto::{PublicKey, TotpSecret, TotpVerifier};
use rapport_keystore::SecretStore;
use rapport_protocol::invite::InviteCode;
use rapport_protocol::v1::{
    AuthSettings, Error, ErrorCode, IpcOk, RecoveryCodes, TotpPending, ipc_message::Body,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::auth_store;
use crate::invite::InviteFile;
use crate::sessions::hooks::{AuditSink, LogAudit, note};
use crate::signal::DeviceIdStore;
use rapport_protocol::audit::{Event, PasswordHow};

/// Wrong current passwords before the settings lock.
pub const MAX_FAILURES: u32 = 5;
/// How long the settings stay locked.
pub const LOCK_S: u64 = 15 * 60;
/// How long a TOTP secret waits for its confirming code.
pub const PENDING_S: u64 = 10 * 60;
/// Wrong confirming codes before a pending TOTP secret is dropped.
const MAX_CONFIRM_FAILURES: u32 = 5;
const PENDING_ID_LEN: usize = 16;
/// Shown in authenticator apps.
const TOTP_ISSUER: &str = "Rapport";

/// `settings.toml`: not secret.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SettingsFile {
    #[serde(default)]
    password_set_at_s: u64,
    #[serde(default)]
    failures: u32,
    #[serde(default)]
    locked_until_s: u64,
    /// The tray said once that no password is set (design §2.1).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    no_password_notice_shown: bool,
}

/// A TOTP secret shown to the user, not yet confirmed.
struct Pending {
    id: [u8; PENDING_ID_LEN],
    secret: TotpSecret,
    expires_at_s: u64,
    wrong_codes: u32,
}

/// The reply to one request: a message body, or an `Error`.
pub type Reply = Result<Body, Error>;

fn error(code: ErrorCode) -> Error {
    Error {
        code: code.into(),
        ..Default::default()
    }
}

fn error_with(code: ErrorCode, args: &[(&str, String)]) -> Error {
    Error {
        code: code.into(),
        args: args
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect::<HashMap<_, _>>(),
        ..Default::default()
    }
}

fn local_fault(what: &str, e: impl std::fmt::Display) -> Error {
    tracing::error!("settings: {what}: {e}");
    Error {
        code: ErrorCode::Internal.into(),
        debug: what.to_owned(),
        ..Default::default()
    }
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub struct Settings {
    store: Arc<dyn SecretStore>,
    agent_pk: PublicKey,
    ids: Arc<dyn DeviceIdStore>,
    invite: Option<Arc<InviteFile>>,
    file: PathBuf,
    /// Words tied to this computer for the password rules.
    user_inputs: Vec<String>,
    inner: Mutex<Inner>,
    /// Bumped after every change, for watching clients.
    changed: watch::Sender<u64>,
    /// Changes are recorded; `GetAuditLog` reads it (audit design §5.2).
    audit: Arc<dyn AuditSink>,
    /// Self-join goes off with TOTP (trusted-devices design §3.7).
    controllers: Option<Arc<crate::controllers::ControllerList>>,
}

struct Inner {
    file: SettingsFile,
    pending: Option<Pending>,
}

impl Settings {
    pub fn new(
        store: Arc<dyn SecretStore>,
        agent_pk: PublicKey,
        ids: Arc<dyn DeviceIdStore>,
        invite: Option<Arc<InviteFile>>,
        file: PathBuf,
    ) -> Self {
        let loaded = match std::fs::read_to_string(&file) {
            // In stage 2 the same user could delete the file anyway (design
            // §4): an unreadable one is not worth locking the owner out.
            Ok(t) => toml::from_str(&t).unwrap_or_else(|e| {
                tracing::warn!("ignoring unreadable {}: {e}", file.display());
                SettingsFile::default()
            }),
            Err(_) => SettingsFile::default(),
        };
        let user_inputs = ["USERNAME", "COMPUTERNAME", "USER", "HOSTNAME"]
            .iter()
            .filter_map(|v| std::env::var(v).ok())
            .filter(|v| !v.is_empty())
            .collect();
        Self {
            store,
            agent_pk,
            ids,
            invite,
            file,
            user_inputs,
            inner: Mutex::new(Inner {
                file: loaded,
                pending: None,
            }),
            changed: watch::channel(0).0,
            audit: Arc::new(LogAudit),
            controllers: None,
        }
    }

    pub fn with_controllers(mut self, list: Arc<crate::controllers::ControllerList>) -> Self {
        self.controllers = Some(list);
        self
    }

    /// Records changes in `audit` (the run log otherwise).
    pub fn with_audit(mut self, audit: Arc<dyn AuditSink>) -> Self {
        self.audit = audit;
        self
    }

    /// Changes to watch (`AuthSettings` events for clients watching status).
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    /// Whether the tray should say, this once, that no password is set
    /// (design §2.1). Remembered in `settings.toml`; runs on a blocking
    /// thread.
    pub async fn no_password_notice_due(self: &Arc<Self>) -> bool {
        let me = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut inner = me.lock();
            if inner.file.no_password_notice_shown || me.password_set().unwrap_or(true) {
                return false;
            }
            inner.file.no_password_notice_shown = true;
            if let Err(e) = me.save(&inner.file) {
                tracing::warn!("settings: notice not remembered: {}", e.debug);
            }
            true
        })
        .await
        .unwrap_or(false)
    }

    /// Handles one request on a blocking thread. `elevated`: the client's
    /// token is elevated (UAC).
    pub async fn request(self: &Arc<Self>, body: Body, elevated: bool) -> Reply {
        let me = self.clone();
        match tokio::task::spawn_blocking(move || me.handle(body, elevated, now_s())).await {
            Ok(r) => r,
            Err(e) => Err(local_fault("settings task", e)),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn handle(&self, body: Body, elevated: bool, now: u64) -> Reply {
        let mut inner = self.lock();
        if let Some(p) = &inner.pending
            && p.expires_at_s <= now
        {
            inner.pending = None;
        }
        let reply = match body {
            Body::GetAuthSettings(_) => self.auth_settings(&inner, elevated, now),
            Body::SetPassword(m) => {
                let current = Zeroizing::new(m.current_password);
                let new = Zeroizing::new(m.new_password);
                self.set_password(&mut inner, &current, &new, elevated, now)
            }
            Body::TotpBegin(m) => {
                let current = Zeroizing::new(m.current_password);
                self.totp_begin(&mut inner, &current, now)
            }
            Body::TotpConfirm(m) => {
                let code = Zeroizing::new(m.code);
                self.totp_confirm(&mut inner, &m.pending_id, &code, now)
            }
            Body::TotpCancel(m) => {
                if inner
                    .pending
                    .as_ref()
                    .is_some_and(|p| bool::from(p.id.ct_eq(m.pending_id.as_slice())))
                {
                    inner.pending = None;
                }
                Ok(Body::Ok(IpcOk {}))
            }
            Body::TotpDisable(m) => {
                let current = Zeroizing::new(m.current_password);
                self.totp_disable(&mut inner, &current, now)
            }
            Body::RegenerateRecoveryCodes(m) => {
                let current = Zeroizing::new(m.current_password);
                self.regenerate(&mut inner, &current, now)
            }
            Body::SetInviteCode(m) => {
                let raw = Zeroizing::new(m.invite_code);
                self.set_invite(&raw)
            }
            Body::GetAuditLog(m) => Ok(Body::AuditLogPage(self.audit.page(m.before_seq, m.limit))),
            _ => Err(error(ErrorCode::UnexpectedMessage)),
        };
        if matches!(reply, Ok(ref b) if !matches!(b, Body::AuthSettings(_) | Body::TotpPending(_) | Body::AuditLogPage(_)))
        {
            self.changed.send_modify(|n| *n = n.wrapping_add(1));
        }
        reply
    }

    fn auth_settings(&self, inner: &Inner, elevated: bool, now: u64) -> Reply {
        let password_set = self.password_set()?;
        let totp =
            auth_store::totp_status(&*self.store).map_err(|e| local_fault("reading TOTP", e))?;
        let locked = inner.file.locked_until_s > now;
        Ok(Body::AuthSettings(AuthSettings {
            password_set,
            password_set_at_s: if password_set {
                inner.file.password_set_at_s
            } else {
                0
            },
            totp_enabled: totp.is_some(),
            recovery_codes_left: totp.map_or(0, |n| u32::try_from(n).unwrap_or(u32::MAX)),
            settings_locked: locked,
            settings_locked_until_s: if locked { inner.file.locked_until_s } else { 0 },
            client_elevated: elevated,
        }))
    }

    fn password_set(&self) -> Result<bool, Error> {
        auth_store::load_password(&*self.store, &self.agent_pk)
            .map(|r| r.is_some())
            .map_err(|e| local_fault("reading the password record", e))
    }

    /// Fails while locked.
    fn check_unlocked(&self, inner: &Inner, now: u64) -> Result<(), Error> {
        let until = inner.file.locked_until_s;
        if until > now {
            let mut e = error_with(
                ErrorCode::SettingsLocked,
                &[("retry_after_s", (until - now).to_string())],
            );
            e.retry_after_s = u32::try_from(until - now).unwrap_or(u32::MAX);
            return Err(e);
        }
        Ok(())
    }

    /// Checks the current password against the stored record. With no
    /// record there is nothing to check.
    fn check_current(&self, inner: &mut Inner, current: &str, now: u64) -> Result<(), Error> {
        self.check_unlocked(inner, now)?;
        let record = auth_store::load_password(&*self.store, &self.agent_pk)
            .map_err(|e| local_fault("reading the password record", e))?;
        let Some(record) = record else {
            return Ok(());
        };
        let normalized = password::normalize(current);
        let ok = !normalized.is_empty()
            && record
                .verify_locally(normalized.as_bytes(), &self.agent_pk)
                .map_err(|e| local_fault("checking the password", e))?;
        if ok {
            if inner.file.failures != 0 {
                inner.file.failures = 0;
                self.save(&inner.file)?;
            }
            return Ok(());
        }
        inner.file.failures += 1;
        if inner.file.failures >= MAX_FAILURES {
            inner.file.failures = 0;
            inner.file.locked_until_s = now + LOCK_S;
            tracing::warn!("settings: too many wrong current passwords; locked for {LOCK_S} s");
            note(&*self.audit, Event::SettingsLocked { duration_s: LOCK_S });
            self.save(&inner.file)?;
            self.changed.send_modify(|n| *n = n.wrapping_add(1));
            return self.check_unlocked(inner, now);
        }
        tracing::info!("settings: wrong current password ({})", inner.file.failures);
        self.save(&inner.file)?;
        Err(error_with(
            ErrorCode::CurrentPasswordWrong,
            &[(
                "attempts_left",
                (MAX_FAILURES - inner.file.failures).to_string(),
            )],
        ))
    }

    /// Like [`Self::check_current`], but a password must already be set.
    fn require_current(&self, inner: &mut Inner, current: &str, now: u64) -> Result<(), Error> {
        if !self.password_set()? {
            return Err(error(ErrorCode::NotAllowed));
        }
        self.check_current(inner, current, now)
    }

    fn save(&self, file: &SettingsFile) -> Result<(), Error> {
        let text = toml::to_string(file).map_err(|e| local_fault("saving settings", e))?;
        rapport_keystore::write_atomic(&self.file, text.as_bytes())
            .map_err(|e| local_fault("saving settings", e))
    }

    fn set_password(
        &self,
        inner: &mut Inner,
        current: &str,
        new: &str,
        elevated: bool,
        now: u64,
    ) -> Reply {
        self.check_unlocked(inner, now)?;
        let new = password::normalize(new);
        let device_id = self.ids.device_id();
        let inputs: Vec<&str> = self.user_inputs.iter().map(String::as_str).collect();
        if let Err(r) = password::check(&new, device_id.as_deref(), &inputs) {
            return Err(rejected(&r));
        }
        let had = self.password_set()?;
        // A forgotten password: an elevated client may reset it.
        if !elevated {
            self.check_current(inner, current, now)?;
        }
        auth_store::set_password(&*self.store, new.as_bytes(), &self.agent_pk)
            .map_err(|e| local_fault("saving the password", e))?;
        inner.file.password_set_at_s = now;
        inner.file.failures = 0;
        self.save(&inner.file)?;
        tracing::info!(
            "settings: password {}",
            if elevated {
                "reset (elevated client)"
            } else {
                "set"
            }
        );
        let how = match (had, elevated) {
            (false, _) => PasswordHow::First,
            (true, false) => PasswordHow::Change,
            (true, true) => PasswordHow::ElevatedReset,
        };
        note(&*self.audit, Event::PasswordSet { how });
        Ok(Body::Ok(IpcOk {}))
    }

    fn totp_begin(&self, inner: &mut Inner, current: &str, now: u64) -> Reply {
        self.require_current(inner, current, now)?;
        let secret = TotpSecret::generate().map_err(|e| local_fault("making a TOTP secret", e))?;
        let mut id = [0u8; PENDING_ID_LEN];
        getrandom::fill(&mut id).map_err(|e| local_fault("random", e))?;
        let account = self.ids.device_id().unwrap_or_else(|| "agent".into());
        let uri = secret.otpauth_uri(TOTP_ISSUER, &account);
        let expires_at_s = now + PENDING_S;
        inner.pending = Some(Pending {
            id,
            secret,
            expires_at_s,
            wrong_codes: 0,
        });
        tracing::info!("settings: TOTP setup started");
        Ok(Body::TotpPending(TotpPending {
            pending_id: id.to_vec(),
            otpauth_uri: uri.to_string(),
            expires_at_s,
        }))
    }

    fn totp_confirm(&self, inner: &mut Inner, id: &[u8], code: &str, now: u64) -> Reply {
        let Some(p) = inner
            .pending
            .as_mut()
            .filter(|p| bool::from(p.id.ct_eq(id)))
        else {
            return Err(error(ErrorCode::TotpSetupExpired));
        };
        let mut verifier = TotpVerifier::new(p.secret.clone(), None);
        let step = match verifier.verify(code.trim(), now) {
            Ok(step) => step,
            Err(_) => {
                p.wrong_codes += 1;
                if p.wrong_codes >= MAX_CONFIRM_FAILURES {
                    inner.pending = None;
                    return Err(error(ErrorCode::TotpSetupExpired));
                }
                return Err(error(ErrorCode::TotpCodeWrong));
            }
        };
        let Some(p) = inner.pending.take() else {
            return Err(error(ErrorCode::TotpSetupExpired));
        };
        let codes = auth_store::enable_totp_with(&*self.store, &p.secret, Some(step))
            .map_err(|e| local_fault("saving TOTP", e))?;
        tracing::info!("settings: TOTP turned on");
        note(&*self.audit, Event::TotpEnabled {});
        Ok(recovery_codes(codes))
    }

    fn totp_disable(&self, inner: &mut Inner, current: &str, now: u64) -> Reply {
        self.require_current(inner, current, now)?;
        auth_store::disable_totp(&*self.store).map_err(|e| local_fault("turning TOTP off", e))?;
        inner.pending = None;
        tracing::info!("settings: TOTP turned off");
        note(&*self.audit, Event::TotpDisabled {});
        // Self-join without TOTP would let a leaked password become a
        // trusted device: it goes off too (design §3.7).
        if let Some(list) = &self.controllers {
            match list.on_totp_disabled() {
                Ok(true) => note(
                    &*self.audit,
                    Event::ControllerListChanged {
                        change: rapport_protocol::audit::ListChange::SelfJoinOff,
                        controller: None,
                    },
                ),
                Ok(false) => {}
                Err(e) => tracing::warn!("cannot turn self-join off: {e}"),
            }
        }
        Ok(Body::Ok(IpcOk {}))
    }

    fn regenerate(&self, inner: &mut Inner, current: &str, now: u64) -> Reply {
        self.require_current(inner, current, now)?;
        match auth_store::regenerate_recovery_codes(&*self.store)
            .map_err(|e| local_fault("making recovery codes", e))?
        {
            Some(codes) => {
                tracing::info!("settings: new recovery codes");
                note(
                    &*self.audit,
                    Event::RecoveryCodesRegenerated {
                        count: u32::try_from(codes.len()).unwrap_or(u32::MAX),
                    },
                );
                Ok(recovery_codes(codes))
            }
            None => Err(error(ErrorCode::NotAllowed)),
        }
    }

    fn set_invite(&self, raw: &str) -> Reply {
        let Some(invite) = &self.invite else {
            return Err(error(ErrorCode::NotAllowed));
        };
        let Some(code) = InviteCode::parse(raw) else {
            return Err(error(ErrorCode::InviteInvalid));
        };
        invite.give(code);
        tracing::info!("settings: invite code entered");
        note(&*self.audit, Event::InviteCodeSet {});
        Ok(Body::Ok(IpcOk {}))
    }
}

fn rejected(r: &Rejection) -> Error {
    let mut args = vec![("rule", r.rule().to_owned())];
    if let Rejection::TooWeak {
        score,
        warning,
        suggestions,
    } = r
    {
        args.push(("score", score.to_string()));
        if let Some(w) = warning {
            args.push(("warning", w.clone()));
        }
        if !suggestions.is_empty() {
            args.push(("suggestions", suggestions.join(",")));
        }
    }
    error_with(ErrorCode::PasswordRejected, &args)
}

fn recovery_codes(codes: Vec<Zeroizing<String>>) -> Body {
    Body::RecoveryCodes(RecoveryCodes {
        codes: codes.iter().map(|c| c.as_str().to_owned()).collect(),
    })
}

#[cfg(test)]
mod tests;
