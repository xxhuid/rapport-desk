//! The "This computer's remote access" page (`docs/stage2-unattended-design.md`
//! §2): commands that change the local agent's password, verification code
//! and invite code.
//!
//! Passwords are wrapped into wiped `Password`s as soon as they arrive and
//! go nowhere but the local agent. The agent decides; failures come back as
//! reason codes (`settings-error-<reason>` in `client.ftl`) with their
//! arguments, never as text. What must be shown to the user (the QR code and
//! its secret, recovery codes) is handed to the UI once and not kept here;
//! this side's copies of secrets, in and out, are `Zeroizing`.

use std::collections::HashMap;

use rapport_controller::{Password, Refusal, SettingsError};
use rapport_protocol::v1::{AuthSettings, ErrorCode};
use serde::{Deserialize, Serialize};
use tauri::Manager;
use zeroize::Zeroizing;

use crate::commands::{Client, Failure, from_hex, to_hex};

/// UI event ([`UiAuthSettings`] or `null` without an agent).
pub const AUTH_EVENT: &str = "auth-settings";
/// UI event: open a page (`unattended`), from `--page` or a second start.
pub const PAGE_EVENT: &str = "open-page";
/// The command-line flag naming the page to open.
pub const PAGE_ARG: &str = "--page";
/// The page that the tray menu and the first-run notice open.
pub const UNATTENDED_PAGE: &str = "unattended";

/// What the settings page and the home card show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UiAuthSettings {
    pub password_set: bool,
    /// `None` when not known (set before this was recorded).
    pub password_set_at_s: Option<u64>,
    pub totp_enabled: bool,
    pub recovery_codes_left: u32,
    /// While too many wrong current passwords lock the settings.
    pub locked_until_s: Option<u64>,
    /// This client runs elevated: a forgotten password can be reset.
    pub elevated: bool,
}

impl From<&AuthSettings> for UiAuthSettings {
    fn from(s: &AuthSettings) -> Self {
        Self {
            password_set: s.password_set,
            password_set_at_s: (s.password_set_at_s != 0).then_some(s.password_set_at_s),
            totp_enabled: s.totp_enabled,
            recovery_codes_left: s.recovery_codes_left,
            locked_until_s: (s.settings_locked && s.settings_locked_until_s != 0)
                .then_some(s.settings_locked_until_s),
            elevated: s.client_elevated,
        }
    }
}

/// Why a settings request failed: `settings-error-<reason>`, with the
/// agent's arguments (codes and numbers, never the password).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsFailure {
    pub reason: &'static str,
    /// Boxed: commands return this as their error, kept small.
    #[serde(flatten)]
    pub args: Box<FailureArgs>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FailureArgs {
    /// For `password-rejected`: `too-short`, `too-long`, `too-weak`,
    /// `contains-device-id`.
    pub rule: Option<String>,
    /// For `too-weak`: `zxcvbn` feedback codes (`password-warning-<code>`,
    /// `password-suggestion-<code>`).
    pub warning: Option<String>,
    pub suggestions: Vec<String>,
    /// For `current-password-wrong`.
    pub attempts_left: Option<u32>,
    /// For `settings-locked`.
    pub retry_after_s: Option<u32>,
    /// Technical detail for diagnosis (English); never secrets.
    pub detail: Option<String>,
}

impl SettingsFailure {
    #[cfg(test)]
    pub const REASONS: [&'static str; 13] = [
        "password-rejected",
        "current-password-wrong",
        "settings-locked",
        "totp-code-wrong",
        "totp-setup-expired",
        "password-needed",
        "permission-denied",
        "invite-invalid",
        "agent-not-running",
        "agent-no-reply",
        "elevation-cancelled",
        "mismatch",
        "internal",
    ];

    pub fn new(reason: &'static str) -> Self {
        Self {
            reason,
            ..Self::default()
        }
    }

    fn with(reason: &'static str, detail: impl std::fmt::Display) -> Self {
        let mut f = Self::new(reason);
        f.args.detail = Some(detail.to_string());
        f
    }

    fn refused(r: &Refusal) -> Self {
        let reason = match r.code {
            ErrorCode::PasswordRejected => "password-rejected",
            ErrorCode::CurrentPasswordWrong => "current-password-wrong",
            ErrorCode::SettingsLocked => "settings-locked",
            ErrorCode::TotpCodeWrong => "totp-code-wrong",
            ErrorCode::TotpSetupExpired => "totp-setup-expired",
            // A password must be set first (TOTP, recovery codes).
            ErrorCode::NotAllowed => "password-needed",
            ErrorCode::PermissionDenied => "permission-denied",
            ErrorCode::InviteInvalid => "invite-invalid",
            other => {
                return Self::with("internal", format!("{other:?}"));
            }
        };
        let args = FailureArgs {
            // The agent's rule codes use `_`; message IDs use `-`.
            rule: r.arg("rule").map(|s| s.replace('_', "-")),
            warning: r.arg("warning").map(str::to_owned),
            suggestions: r
                .arg("suggestions")
                .map(|s| {
                    s.split(',')
                        .filter(|c| !c.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
            attempts_left: r.arg_u32("attempts_left"),
            retry_after_s: r.arg_u32("retry_after_s"),
            detail: None,
        };
        Self {
            reason,
            args: Box::new(args),
        }
    }
}

impl From<SettingsError> for SettingsFailure {
    fn from(e: SettingsError) -> Self {
        match e {
            SettingsError::Refused(r) => Self::refused(&r),
            SettingsError::Ipc(rapport_ipc::IpcError::Timeout) => Self::new("agent-no-reply"),
            SettingsError::Ipc(rapport_ipc::IpcError::Closed) => Self::new("agent-not-running"),
            other => Self::with("internal", other),
        }
    }
}

impl From<Failure> for SettingsFailure {
    fn from(f: Failure) -> Self {
        match f.reason {
            "agent-not-running" | "agent-untrusted" => Self::new("agent-not-running"),
            _ => {
                let mut s = Self::new("internal");
                s.args.detail = f.detail;
                s
            }
        }
    }
}

fn link(app: &tauri::AppHandle) -> Result<rapport_controller::AgentLink, SettingsFailure> {
    Ok(app.state::<Client>().controller.link()?)
}

/// The settings, or `None` without a working agent connection.
#[tauri::command]
pub async fn auth_settings(app: tauri::AppHandle) -> Option<UiAuthSettings> {
    let link = link(&app).ok()?;
    link.auth_settings().await.ok().map(|s| (&s).into())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordChange {
    /// Absent when none is set yet, or when resetting elevated.
    pub current: Option<String>,
    pub new: String,
    /// The second entry; compared here so neither stays in the UI.
    pub repeat: String,
}

#[tauri::command]
pub async fn set_password(
    app: tauri::AppHandle,
    change: PasswordChange,
) -> Result<(), SettingsFailure> {
    let PasswordChange {
        current,
        new,
        repeat,
    } = change;
    let current = current.filter(|c| !c.is_empty()).map(Password::new);
    let (new, repeat) = (Password::new(new), Password::new(repeat));
    if !new.same_as(&repeat) {
        return Err(SettingsFailure::new("mismatch"));
    }
    link(&app)?.set_password(current.as_ref(), &new).await?;
    tracing::info!("unattended settings: password changed");
    Ok(())
}

/// A started TOTP setup for the wizard's QR step.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpSetupView {
    /// Pass to `totp_confirm` / `totp_cancel` (not secret).
    pub setup: String,
    /// The `otpauth://` URI drawn as an SVG QR code.
    pub qr_svg: Zeroizing<String>,
    /// The secret in groups of four, for typing it in by hand.
    pub secret: Zeroizing<String>,
    pub expires_at_s: u64,
}

#[tauri::command]
pub async fn totp_begin(
    app: tauri::AppHandle,
    current: String,
) -> Result<TotpSetupView, SettingsFailure> {
    let current = Password::new(current);
    let setup = link(&app)?.totp_begin(&current).await?;
    let qr_svg = qr_svg(&setup.uri).map_err(|e| SettingsFailure::with("internal", e))?;
    Ok(TotpSetupView {
        setup: to_hex(&setup.pending_id),
        qr_svg,
        secret: grouped_secret(&setup.uri),
        expires_at_s: setup.expires_at_s,
    })
}

fn setup_id(s: &str) -> Result<[u8; 16], SettingsFailure> {
    from_hex(s).ok_or_else(|| SettingsFailure::new("totp-setup-expired"))
}

#[tauri::command]
pub async fn totp_confirm(
    app: tauri::AppHandle,
    setup: String,
    code: Zeroizing<String>,
) -> Result<Vec<Zeroizing<String>>, SettingsFailure> {
    let code = Zeroizing::new(
        code.chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>(),
    );
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SettingsFailure::new("totp-code-wrong"));
    }
    let codes = link(&app)?.totp_confirm(&setup_id(&setup)?, &code).await?;
    tracing::info!("unattended settings: verification code turned on");
    Ok(codes.0)
}

#[tauri::command]
pub async fn totp_cancel(app: tauri::AppHandle, setup: String) -> Result<(), SettingsFailure> {
    link(&app)?.totp_cancel(&setup_id(&setup)?).await?;
    Ok(())
}

#[tauri::command]
pub async fn totp_disable(app: tauri::AppHandle, current: String) -> Result<(), SettingsFailure> {
    let current = Password::new(current);
    link(&app)?.totp_disable(&current).await?;
    tracing::info!("unattended settings: verification code turned off");
    Ok(())
}

#[tauri::command]
pub async fn regenerate_recovery_codes(
    app: tauri::AppHandle,
    current: String,
) -> Result<Vec<Zeroizing<String>>, SettingsFailure> {
    let current = Password::new(current);
    let codes = link(&app)?.regenerate_recovery_codes(&current).await?;
    tracing::info!("unattended settings: recovery codes regenerated");
    Ok(codes.0)
}

#[tauri::command]
pub async fn set_invite_code(
    app: tauri::AppHandle,
    code: Zeroizing<String>,
) -> Result<(), SettingsFailure> {
    let code = Zeroizing::new(code.trim().to_owned());
    if rapport_protocol::invite::InviteCode::parse(&code).is_none() {
        return Err(SettingsFailure::new("invite-invalid"));
    }
    link(&app)?.set_invite_code(&code).await?;
    Ok(())
}

/// Saves recovery codes to a text file the user picks. `heading` is the
/// localized first line.
#[tauri::command]
pub async fn save_recovery_codes(
    app: tauri::AppHandle,
    heading: String,
    codes: Vec<Zeroizing<String>>,
    file_name: String,
) -> Result<bool, SettingsFailure> {
    use tauri_plugin_dialog::DialogExt;
    let picked = app
        .dialog()
        .file()
        .set_file_name(&file_name)
        .add_filter("Text", &["txt"])
        .blocking_save_file();
    let Some(path) = picked.and_then(|p| p.into_path().ok()) else {
        return Ok(false);
    };
    let mut text = Zeroizing::new(heading);
    text.push_str("\r\n\r\n");
    for c in &codes {
        text.push_str(c);
        text.push_str("\r\n");
    }
    std::fs::write(&path, text.as_bytes()).map_err(|e| SettingsFailure::with("internal", e))?;
    tracing::info!("recovery codes saved to a file the user picked");
    Ok(true)
}

/// The page named on the command line, once (the UI asks at start).
#[tauri::command]
pub fn initial_page(state: tauri::State<'_, Client>) -> Option<String> {
    state.initial_page.lock().ok().and_then(|mut p| p.take())
}

/// Starts this program again elevated (UAC) on the settings page, so a
/// forgotten password can be reset (design §2.4); this instance then
/// exits.
#[tauri::command]
pub fn restart_elevated(app: tauri::AppHandle) -> Result<(), SettingsFailure> {
    if app.state::<Client>().busy() {
        return Err(SettingsFailure::new("internal"));
    }
    elevate::relaunch().map_err(|e| match e {
        elevate::Error::Cancelled => SettingsFailure::new("elevation-cancelled"),
        elevate::Error::Other(d) => SettingsFailure::with("internal", d),
    })?;
    tracing::info!("restarting elevated for a password reset");
    app.exit(0);
    Ok(())
}

/// `--page <name>`: the page to open first.
pub fn page_from_args<S: AsRef<str>>(args: &[S]) -> Option<String> {
    let i = args.iter().position(|a| a.as_ref() == PAGE_ARG)?;
    let page = args.get(i + 1)?.as_ref();
    (page == UNATTENDED_PAGE).then(|| page.to_owned())
}

/// Draws `text` as an SVG QR code (black on white, scales with CSS).
fn qr_svg(text: &str) -> Result<Zeroizing<String>, qrcode::types::QrError> {
    use qrcode::render::svg;
    let code = qrcode::QrCode::with_error_correction_level(text, qrcode::EcLevel::M)?;
    Ok(Zeroizing::new(
        code.render::<svg::Color<'_>>()
            .min_dimensions(200, 200)
            .quiet_zone(true)
            .dark_color(svg::Color("#000000"))
            .light_color(svg::Color("#ffffff"))
            .build(),
    ))
}

/// The `secret=` of an `otpauth://` URI, in groups of four.
fn grouped_secret(uri: &str) -> Zeroizing<String> {
    let query = uri.split_once('?').map_or("", |(_, q)| q);
    let params: HashMap<&str, &str> = query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .collect();
    let secret = params.get("secret").copied().unwrap_or_default();
    let mut out = Zeroizing::new(String::with_capacity(secret.len() * 5 / 4 + 1));
    for (i, c) in secret.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

/// Starting elevated (Windows `runas`).
pub mod elevate {
    /// The flag a relaunched instance gets: wait for this process to exit
    /// before taking the single-instance lock.
    pub const WAIT_ARG: &str = "--wait-for-exit";

    #[derive(Debug)]
    pub enum Error {
        /// The user said no to UAC (Windows only so far).
        #[cfg_attr(not(windows), allow(dead_code))]
        Cancelled,
        Other(String),
    }

    #[cfg(windows)]
    pub fn relaunch() -> Result<(), Error> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{ERROR_CANCELLED, GetLastError};
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let exe = std::env::current_exe().map_err(|e| Error::Other(e.to_string()))?;
        let wide = |s: &std::ffi::OsStr| -> Vec<u16> {
            s.encode_wide().chain(std::iter::once(0)).collect()
        };
        let params = format!(
            "{} {} {} {}",
            super::PAGE_ARG,
            super::UNATTENDED_PAGE,
            WAIT_ARG,
            std::process::id()
        );
        let (verb, file, args) = (
            wide("runas".as_ref()),
            wide(exe.as_os_str()),
            wide(params.as_ref()),
        );
        // SAFETY: NUL-terminated UTF-16 strings that outlive the call; no
        // owner window.
        let r = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                args.as_ptr(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        // Values above 32 mean success.
        if r as usize > 32 {
            return Ok(());
        }
        // SAFETY: reads this thread's last error, set by ShellExecuteW.
        let err = unsafe { GetLastError() };
        if err == ERROR_CANCELLED {
            Err(Error::Cancelled)
        } else {
            Err(Error::Other(format!("ShellExecuteW failed ({err})")))
        }
    }

    #[cfg(not(windows))]
    pub fn relaunch() -> Result<(), Error> {
        Err(Error::Other("not supported on this platform".into()))
    }

    /// `--wait-for-exit <pid>`: waits (at most 10 s) for the instance that
    /// started this one to exit.
    pub fn wait_for_parent<S: AsRef<str>>(args: &[S]) {
        let Some(i) = args.iter().position(|a| a.as_ref() == WAIT_ARG) else {
            return;
        };
        let Some(pid) = args.get(i + 1).and_then(|p| p.as_ref().parse::<u32>().ok()) else {
            return;
        };
        wait(pid);
    }

    #[cfg(windows)]
    fn wait(pid: u32) {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
        };
        // SAFETY: plain handle calls; the handle is closed once.
        unsafe {
            let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
            if h.is_null() {
                return;
            }
            WaitForSingleObject(h, 10_000);
            CloseHandle(h);
        }
    }

    #[cfg(not(windows))]
    fn wait(_pid: u32) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use rapport_controller::Refusal;

    #[test]
    fn settings_map_for_the_ui() {
        let s = UiAuthSettings::from(&AuthSettings {
            password_set: true,
            password_set_at_s: 0,
            totp_enabled: true,
            recovery_codes_left: 2,
            settings_locked: true,
            settings_locked_until_s: 99,
            client_elevated: false,
        });
        assert_eq!(s.password_set_at_s, None);
        assert_eq!(s.locked_until_s, Some(99));
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["recoveryCodesLeft"], 2);
        assert_eq!(json["lockedUntilS"], 99);
    }

    #[test]
    fn refusals_become_codes_with_arguments() {
        let r = Refusal {
            code: ErrorCode::PasswordRejected,
            args: [
                ("rule".into(), "too_weak".into()),
                ("warning".into(), "this-is-a-common-password".into()),
                (
                    "suggestions".into(),
                    "add-another-word-or-two,avoid-sequences".into(),
                ),
            ]
            .into(),
        };
        let f = SettingsFailure::refused(&r);
        assert_eq!(f.reason, "password-rejected");
        assert_eq!(f.args.rule.as_deref(), Some("too-weak"));
        assert_eq!(f.args.warning.as_deref(), Some("this-is-a-common-password"));
        assert_eq!(
            f.args.suggestions,
            ["add-another-word-or-two", "avoid-sequences"]
        );

        let f = SettingsFailure::refused(&Refusal {
            code: ErrorCode::CurrentPasswordWrong,
            args: [("attempts_left".into(), "3".into())].into(),
        });
        assert_eq!(
            (f.reason, f.args.attempts_left),
            ("current-password-wrong", Some(3))
        );

        let f = SettingsFailure::refused(&Refusal {
            code: ErrorCode::SessionTimeout,
            args: HashMap::new(),
        });
        assert_eq!(f.reason, "internal");
        for code in [
            ErrorCode::PasswordRejected,
            ErrorCode::CurrentPasswordWrong,
            ErrorCode::SettingsLocked,
            ErrorCode::TotpCodeWrong,
            ErrorCode::TotpSetupExpired,
            ErrorCode::NotAllowed,
            ErrorCode::PermissionDenied,
            ErrorCode::InviteInvalid,
        ] {
            let reason = SettingsFailure::refused(&Refusal {
                code,
                args: HashMap::new(),
            })
            .reason;
            assert!(SettingsFailure::REASONS.contains(&reason), "{reason}");
        }
    }

    #[test]
    fn the_secret_is_grouped_for_typing() {
        let uri = "otpauth://totp/Rapport:123?secret=JBSWY3DPEHPK3PXP&issuer=Rapport";
        assert_eq!(grouped_secret(uri).as_str(), "JBSW Y3DP EHPK 3PXP");
        assert_eq!(grouped_secret("otpauth://totp/x").as_str(), "");
    }

    #[test]
    fn the_qr_code_is_an_svg() {
        let svg = qr_svg("otpauth://totp/Rapport:123?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert!(svg.starts_with("<?xml") || svg.starts_with("<svg"));
        assert!(svg.contains("</svg>"));
    }

    #[test]
    fn wiped_secrets_reach_the_ui_as_plain_strings() {
        let view = TotpSetupView {
            setup: "00".into(),
            qr_svg: Zeroizing::new("<svg/>".into()),
            secret: Zeroizing::new("JBSW Y3DP".into()),
            expires_at_s: 1,
        };
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(json["qrSvg"], "<svg/>");
        assert_eq!(json["secret"], "JBSW Y3DP");
        let codes: Vec<Zeroizing<String>> = serde_json::from_str(r#"["a-b","c-d"]"#).unwrap();
        assert_eq!(serde_json::to_string(&codes).unwrap(), r#"["a-b","c-d"]"#);
    }

    #[test]
    fn pages_come_from_the_command_line() {
        assert_eq!(
            page_from_args(&["rapport-client.exe", "--page", "unattended"]).as_deref(),
            Some("unattended")
        );
        assert_eq!(page_from_args(&["x", "--page", "other"]), None);
        assert_eq!(page_from_args(&["x", "--page"]), None);
        assert_eq!(page_from_args::<&str>(&[]), None);
    }

    #[test]
    fn every_reason_has_a_message_in_each_locale() {
        for (locale, ftl) in [
            ("en", include_str!("../../../../locales/en/client.ftl")),
            (
                "zh-CN",
                include_str!("../../../../locales/zh-CN/client.ftl"),
            ),
        ] {
            for r in SettingsFailure::REASONS {
                let id = format!("\nsettings-error-{r} =");
                assert!(ftl.contains(&id), "{locale} is missing{id}");
            }
            for rule in ["too-short", "too-long", "too-weak", "contains-device-id"] {
                let id = format!("\npassword-rule-{rule} =");
                assert!(ftl.contains(&id), "{locale} is missing{id}");
            }
            // zxcvbn 3 feedback, as `rapport_crypto::password` names it.
            for w in ZXCVBN_WARNINGS {
                let id = format!("\npassword-warning-{w} =");
                assert!(ftl.contains(&id), "{locale} is missing{id}");
            }
            for s in ZXCVBN_SUGGESTIONS {
                let id = format!("\npassword-suggestion-{s} =");
                assert!(ftl.contains(&id), "{locale} is missing{id}");
            }
        }
    }

    const ZXCVBN_WARNINGS: [&str; 12] = [
        "straight-rows-of-keys-are-easy-to-guess",
        "short-keyboard-patterns-are-easy-to-guess",
        "repeats-like-aaa-are-easy-to-guess",
        "repeats-like-abc-abc-are-only-slightly-harder-to-guess",
        "this-is-a-common-password",
        "this-is-similar-to-a-commonly-used-password",
        "sequences-like-abc-are-easy-to-guess",
        "recent-years-are-easy-to-guess",
        "a-word-by-itself-is-easy-to-guess",
        "dates-are-often-easy-to-guess",
        "names-and-surnames-by-themselves-are-easy-to-guess",
        "common-names-and-surnames-are-easy-to-guess",
    ];

    const ZXCVBN_SUGGESTIONS: [&str; 13] = [
        "use-a-few-words-avoid-common-phrases",
        "no-need-for-symbols-digits-or-uppercase-letters",
        "add-another-word-or-two",
        "capitalization-doesnt-help-very-much",
        "all-uppercase-is-almost-as-easy-to-guess-as-all-lowercase",
        "reversed-words-arent-much-harder-to-guess",
        "predictable-substitutions-dont-help-very-much",
        "use-a-longer-keyboard-pattern-with-more-turns",
        "avoid-repeated-words-and-characters",
        "avoid-sequences",
        "avoid-recent-years",
        "avoid-years-that-are-associated-with-you",
        "avoid-dates-and-years-that-are-associated-with-you",
    ];
}
