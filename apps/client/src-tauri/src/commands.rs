//! Commands invoked from the web UI (contract: `apps/client/src/api.ts`,
//! `docs/stage2-client-design.md` §7.2).
//!
//! Nothing here returns user-visible text: failures carry a reason code that
//! the UI localizes, plus an optional technical detail for diagnosis.

use crate::controller::{self, Controller};
use rapport_controller::ConnectError;
use rapport_crypto::SessionId;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;

/// Reasons the client itself produces. Connection failures add the codes
/// of [`ConnectError::reason`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    // Ends of a running session (Windows only so far).
    #[cfg_attr(not(windows), allow(dead_code))]
    Hangup,
    #[cfg_attr(not(windows), allow(dead_code))]
    SessionLost,
    #[cfg_attr(not(windows), allow(dead_code))]
    ConnectionLost,
    #[cfg_attr(not(windows), allow(dead_code))]
    Security,
    // The stage 1 LAN pairing (`dev-lan` builds).
    #[cfg_attr(not(all(windows, feature = "dev-lan")), allow(dead_code))]
    PairingFailed,
    #[cfg_attr(not(all(windows, feature = "dev-lan")), allow(dead_code))]
    WrongPairingCode,
    #[cfg_attr(not(all(windows, feature = "dev-lan")), allow(dead_code))]
    AgentUnreachable,
    // Platforms without the session code yet.
    #[cfg_attr(windows, allow(dead_code))]
    UnsupportedPlatform,
    AlreadyConnected,
    BadDeviceId,
    BadCodeFormat,
    #[cfg_attr(not(windows), allow(dead_code))]
    TakenOver,
    Cancelled,
    IdentityExpired,
    KeyCorrupt,
    StorageUnavailable,
    Internal,
}

impl Reason {
    #[cfg(test)]
    pub const ALL: [Reason; 17] = [
        Reason::Hangup,
        Reason::SessionLost,
        Reason::ConnectionLost,
        Reason::Security,
        Reason::PairingFailed,
        Reason::WrongPairingCode,
        Reason::AgentUnreachable,
        Reason::UnsupportedPlatform,
        Reason::AlreadyConnected,
        Reason::BadDeviceId,
        Reason::BadCodeFormat,
        Reason::TakenOver,
        Reason::Cancelled,
        Reason::IdentityExpired,
        Reason::KeyCorrupt,
        Reason::StorageUnavailable,
        Reason::Internal,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Reason::Hangup => "hangup",
            Reason::SessionLost => "session-lost",
            Reason::ConnectionLost => "connection-lost",
            Reason::Security => "security",
            Reason::PairingFailed => "pairing-failed",
            Reason::WrongPairingCode => "wrong-pairing-code",
            Reason::AgentUnreachable => "agent-unreachable",
            Reason::UnsupportedPlatform => "unsupported-platform",
            Reason::AlreadyConnected => "already-connected",
            Reason::BadDeviceId => "bad-device-id",
            Reason::BadCodeFormat => "bad-code-format",
            Reason::TakenOver => "taken-over",
            Reason::Cancelled => "cancelled",
            Reason::IdentityExpired => "identity-expired",
            Reason::KeyCorrupt => "key-corrupt",
            Reason::StorageUnavailable => "storage-unavailable",
            Reason::Internal => "internal",
        }
    }
}

/// The agent's key changed (design §6.3): what the confirmation dialog
/// shows. The password stays in Rust until the user decides.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityPrompt {
    /// Pass to `confirm_identity` / `cancel_identity`.
    pub attempt: String,
    pub device_id: String,
    pub old_fingerprint: String,
    pub new_fingerprint: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Failure {
    /// `end-reason-<reason>` in `client.ftl`.
    pub reason: &'static str,
    /// Technical detail for diagnosis (English); never secrets.
    pub detail: Option<String>,
    /// For `locked` and `server-busy`.
    pub retry_after_s: Option<u32>,
    /// For `identity-changed`.
    pub identity: Option<Box<IdentityPrompt>>,
}

impl Failure {
    pub fn new(reason: Reason) -> Self {
        Self::code(reason.code())
    }

    pub fn with(reason: Reason, detail: impl std::fmt::Display) -> Self {
        Self {
            detail: Some(detail.to_string()),
            ..Self::new(reason)
        }
    }

    fn code(reason: &'static str) -> Self {
        Self {
            reason,
            detail: None,
            retry_after_s: None,
            identity: None,
        }
    }

    /// A failed connection attempt. Only errors whose text is safe and
    /// useful (fixed reasons, codes) keep a detail.
    pub fn connect(e: &ConnectError) -> Self {
        let mut f = Self::code(e.reason());
        match e {
            ConnectError::Locked { retry_after_s } | ConnectError::ServerBusy { retry_after_s } => {
                f.retry_after_s = *retry_after_s;
            }
            ConnectError::AgentUntrusted(_)
            | ConnectError::SecurityCheckFailed(_)
            | ConnectError::Remote(_)
            | ConnectError::Internal(_) => f.detail = Some(e.to_string()),
            _ => {}
        }
        f
    }
}

/// A rectangle in physical pixels relative to the window's client area.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

/// Application state shared by the commands: the running sessions, by
/// session ID (design §8), and the connection machinery.
pub struct Client {
    #[cfg(windows)]
    pub sessions: Mutex<HashMap<SessionId, crate::session::Active>>,
    #[cfg(not(windows))]
    pub sessions: Mutex<HashMap<SessionId, ()>>,
    pub controller: Controller,
    /// `--page` from the command line, taken once by the UI.
    pub initial_page: Mutex<Option<String>>,
}

impl Client {
    pub fn new(controller: Controller, initial_page: Option<String>) -> Self {
        Self {
            sessions: Mutex::default(),
            controller,
            initial_page: Mutex::new(initial_page),
        }
    }

    pub fn busy(&self) -> bool {
        self.sessions.lock().is_ok_and(|s| !s.is_empty()) || self.controller.attempting()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectRequest {
    pub device_id: String,
    /// Wrapped into a wiped `Password` at once.
    pub password: String,
    /// Empty or absent: no second factor.
    pub second_factor: Option<String>,
    pub view_only: bool,
}

/// Connects to a device through the local agent (design §6). Returns the
/// session ID once the picture can start.
#[tauri::command]
pub async fn connect(
    app: tauri::AppHandle,
    state: tauri::State<'_, Client>,
    request: ConnectRequest,
) -> Result<String, Failure> {
    let ConnectRequest {
        device_id,
        password,
        second_factor,
        view_only,
    } = request;
    let password = rapport_controller::Password::new(password);
    let second_factor = second_factor.map(zeroize::Zeroizing::new);
    if state.busy() {
        return Err(Failure::new(Reason::AlreadyConnected));
    }
    let target = rapport_protocol::device_id::DeviceId::parse(&device_id)
        .map_err(|e| Failure::with(Reason::BadDeviceId, e))?;
    let code = match second_factor.as_deref().map(|c| c.trim()) {
        None | Some("") => None,
        Some(c) => Some(
            rapport_controller::SecondFactorCode::parse(c)
                .map_err(|_| Failure::new(Reason::BadCodeFormat))?,
        ),
    };
    controller::connect(
        app,
        controller::Attempt {
            id: controller::new_attempt_id()?,
            target,
            password,
            code,
            view_only,
            accept_key: None,
        },
    )
    .await
}

/// The user accepted a changed key: connects again with the password kept
/// since (design §6.3).
#[tauri::command]
pub async fn confirm_identity(
    app: tauri::AppHandle,
    state: tauri::State<'_, Client>,
    attempt: String,
) -> Result<String, Failure> {
    if state.busy() {
        return Err(Failure::new(Reason::AlreadyConnected));
    }
    let pending = state.controller.take_pending(&attempt)?;
    controller::connect(app, pending).await
}

/// The user declined a changed key: the kept password is wiped.
#[tauri::command]
pub fn cancel_identity(state: tauri::State<'_, Client>, attempt: String) {
    drop(state.controller.take_pending(&attempt));
}

/// Stops the attempt in progress (the session is hung up and closed).
#[tauri::command]
pub fn cancel_connect(state: tauri::State<'_, Client>) {
    state.controller.cancel();
}

#[tauri::command]
pub fn agent_status(state: tauri::State<'_, Client>) -> controller::UiStatus {
    state.controller.status()
}

/// Devices connected to before, most recent first (the address book; 2.11
/// builds the full view).
#[tauri::command]
pub fn known_devices(
    state: tauri::State<'_, Client>,
) -> Result<Vec<controller::KnownDevice>, Failure> {
    state.controller.known_devices()
}

/// Replaces a controller key that could not be read (design decision 8).
#[tauri::command]
pub fn regenerate_key(state: tauri::State<'_, Client>) -> Result<(), Failure> {
    state.controller.regenerate_key()
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildInfo {
    /// The stage 1 LAN mode is compiled in.
    pub dev_lan: bool,
}

#[tauri::command]
pub fn build_info() -> BuildInfo {
    BuildInfo {
        dev_lan: cfg!(all(windows, feature = "dev-lan")),
    }
}

/// Stage 1 LAN development connection (`dev-lan` builds only).
#[tauri::command]
pub async fn connect_lan(
    app: tauri::AppHandle,
    state: tauri::State<'_, Client>,
    host: String,
    code: String,
    view_only: bool,
) -> Result<String, Failure> {
    #[cfg(all(windows, feature = "dev-lan"))]
    {
        if state.busy() {
            return Err(Failure::new(Reason::AlreadyConnected));
        }
        let id = crate::dev_lan::connect(app, &host, &code, view_only).await?;
        Ok(session_hex(&id))
    }
    #[cfg(not(all(windows, feature = "dev-lan")))]
    {
        let _ = (app, state, host, code, view_only);
        Err(Failure::with(Reason::Internal, "built without dev-lan"))
    }
}

#[tauri::command]
pub async fn disconnect(state: tauri::State<'_, Client>, session: String) -> Result<(), Failure> {
    let id = parse_session(&session)?;
    let active = state.sessions.lock().map_err(internal)?.remove(&id);
    #[cfg(windows)]
    if let Some(a) = active {
        a.hang_up().await;
    }
    #[cfg(not(windows))]
    let _ = active;
    Ok(())
}

/// Web UI areas (the toolbar) that must stay visible above the session's
/// video.
#[tauri::command]
pub fn set_overlay(
    app: tauri::AppHandle,
    session: String,
    rects: Vec<Rect>,
) -> Result<(), Failure> {
    if rects.len() > 16 {
        return Err(Failure::with(
            Reason::Internal,
            "too many overlay rectangles",
        ));
    }
    let id = parse_session(&session)?;
    #[cfg(windows)]
    app.run_on_main_thread(move || crate::video::set_overlay(id, &rects))
        .map_err(internal)?;
    #[cfg(not(windows))]
    let _ = (app, id, rects);
    Ok(())
}

/// Gives keyboard focus to the session's video so keys go to its remote
/// computer.
#[tauri::command]
pub fn focus_video(app: tauri::AppHandle, session: String) -> Result<(), Failure> {
    let id = parse_session(&session)?;
    #[cfg(windows)]
    app.run_on_main_thread(move || crate::video::focus(id))
        .map_err(internal)?;
    #[cfg(not(windows))]
    let _ = (app, id);
    Ok(())
}

/// Picture quality mode for a running session (`docs/milestones.md` 1.6):
/// "auto", "clarity" or "smooth".
#[tauri::command]
pub fn set_quality(
    state: tauri::State<'_, Client>,
    session: String,
    mode: String,
) -> Result<(), Failure> {
    use rapport_protocol::v1::QualityMode;
    let id = parse_session(&session)?;
    let mode = match mode.as_str() {
        "auto" => QualityMode::QualityAuto,
        "clarity" => QualityMode::QualityClarity,
        "smooth" => QualityMode::QualitySmooth,
        _ => return Err(Failure::with(Reason::Internal, "unknown quality mode")),
    };
    #[cfg(windows)]
    if let Some(a) = state.sessions.lock().map_err(internal)?.get(&id) {
        a.send(crate::session::ToNet::Quality(mode));
    }
    #[cfg(not(windows))]
    let _ = (state, id, mode);
    Ok(())
}

/// A session ID as the UI sees it: 32 lowercase hex digits, opaque there.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn session_hex(id: &SessionId) -> String {
    to_hex(id.as_bytes())
}

fn parse_session(s: &str) -> Result<SessionId, Failure> {
    from_hex(s)
        .and_then(|b| SessionId::from_bytes(&b).ok())
        .ok_or_else(|| Failure::with(Reason::Internal, "malformed session id"))
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Exactly 32 hex digits (either case); anything else is refused.
pub fn from_hex(s: &str) -> Option<[u8; 16]> {
    let s = s.as_bytes();
    if s.len() != 32 {
        return None;
    }
    let digit = |c: u8| char::from(c).to_digit(16);
    let mut out = [0u8; 16];
    for (o, [hi, lo]) in out.iter_mut().zip(s.as_chunks::<2>().0) {
        *o = u8::try_from(digit(*hi)? * 16 + digit(*lo)?).ok()?;
    }
    Some(out)
}

pub fn internal(e: impl std::fmt::Display) -> Failure {
    Failure::with(Reason::Internal, e)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every code the UI can be handed.
    fn all_codes() -> Vec<&'static str> {
        let mut v: Vec<&str> = Reason::ALL.iter().map(|r| r.code()).collect();
        v.extend(ConnectError::ALL_REASONS);
        v
    }

    /// Client and connection codes overlap only where they mean the same.
    #[test]
    fn shared_codes_are_deliberate() {
        let ours: Vec<&str> = Reason::ALL.iter().map(|r| r.code()).collect();
        let mut shared: Vec<&str> = ConnectError::ALL_REASONS
            .into_iter()
            .filter(|c| ours.contains(c))
            .collect();
        shared.sort_unstable();
        assert_eq!(shared, ["internal", "security"]);
    }

    /// The UI shows `end-reason-<code>` and `agent-state-<code>`; every
    /// code needs a message in every shipped language (AGENTS.md "多语言").
    #[test]
    fn every_code_has_a_message_in_each_locale() {
        let locales = [
            ("en", include_str!("../../../../locales/en/client.ftl")),
            (
                "zh-CN",
                include_str!("../../../../locales/zh-CN/client.ftl"),
            ),
        ];
        for (locale, ftl) in locales {
            for code in all_codes() {
                let id = format!("\nend-reason-{code} =");
                assert!(ftl.contains(&id), "{locale} is missing{id}");
            }
            for code in controller::UiState::ALL_CODES {
                let id = format!("\nagent-state-{code} =");
                assert!(ftl.contains(&id), "{locale} is missing{id}");
            }
            for code in controller::OFFLINE_REASONS {
                let id = format!("\nagent-offline-{code} =");
                assert!(ftl.contains(&id), "{locale} is missing{id}");
            }
        }
    }

    #[test]
    fn failure_serializes_for_the_ui() {
        let v = serde_json::to_value(Failure::with(Reason::Security, "bad fingerprint"))
            .expect("serializes");
        assert_eq!(v["reason"], "security");
        assert_eq!(v["detail"], "bad fingerprint");
        assert!(v["retryAfterS"].is_null());
        let v = serde_json::to_value(Failure::connect(&ConnectError::Locked {
            retry_after_s: Some(900),
        }))
        .expect("serializes");
        assert_eq!(v["reason"], "locked");
        assert_eq!(v["retryAfterS"], 900);
        assert!(v["detail"].is_null());
    }

    #[test]
    fn password_outcomes_carry_no_detail() {
        for e in [
            ConnectError::WrongPassword,
            ConnectError::SecondFactorNeeded,
            ConnectError::SecondFactorRejected,
        ] {
            assert!(Failure::connect(&e).detail.is_none());
        }
    }

    #[test]
    fn session_ids_round_trip_as_hex() {
        let id: [u8; 16] = std::array::from_fn(|i| (i as u8) * 17);
        let hex = to_hex(&id);
        assert_eq!(hex, "00112233445566778899aabbccddeeff");
        assert_eq!(from_hex(&hex), Some(id));
        assert_eq!(from_hex(&hex.to_uppercase()), Some(id));
    }

    #[test]
    fn malformed_session_ids_are_refused() {
        for bad in [
            "",
            "00",
            "00112233445566778899aabbccddeef",
            "00112233445566778899aabbccddeeff00",
            "0011223344556677889gaabbccddeeff",
            "+0112233445566778899aabbccddeeff",
            "00112233445566778899aabbccddeeé",
        ] {
            assert_eq!(from_hex(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn overlay_rect_deserializes_from_the_ui_shape() {
        let r: Rect =
            serde_json::from_str(r#"{"x":10,"y":0,"width":640,"height":36}"#).expect("parses");
        assert_eq!((r.x, r.y, r.width, r.height), (10, 0, 640, 36));
    }

    #[test]
    fn connect_request_deserializes_from_the_ui_shape() {
        let r: ConnectRequest = serde_json::from_str(
            r#"{"deviceId":"123 4567 8903","password":"pw","secondFactor":null,"viewOnly":true}"#,
        )
        .expect("parses");
        assert_eq!(r.device_id, "123 4567 8903");
        assert!(r.second_factor.is_none() && r.view_only);
    }
}
