//! Commands invoked from the web UI (contract: `apps/client/src/api.ts`).
//!
//! Nothing here returns user-visible text: failures carry a reason code that
//! the UI localizes, plus an optional technical detail for diagnosis.

#[cfg(all(windows, feature = "dev-lan"))]
use rapport_crypto::SessionId;
use serde::{Deserialize, Serialize};
#[cfg(all(windows, feature = "dev-lan"))]
use std::collections::HashMap;
#[cfg(all(windows, feature = "dev-lan"))]
use std::sync::Mutex;

// Builds without the session code construct only a few variants.
#[cfg_attr(not(all(windows, feature = "dev-lan")), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    Hangup,
    SessionLost,
    ConnectionLost,
    Security,
    PairingFailed,
    WrongPairingCode,
    AgentUnreachable,
    // Only constructed by builds without the dev-lan session code.
    #[cfg_attr(all(windows, feature = "dev-lan"), allow(dead_code))]
    UnsupportedBuild,
    #[cfg_attr(all(windows, feature = "dev-lan"), allow(dead_code))]
    UnsupportedPlatform,
    AlreadyConnected,
    Internal,
}

#[derive(Debug, Clone, Serialize)]
pub struct Failure {
    pub reason: Reason,
    pub detail: Option<String>,
}

impl Failure {
    pub fn new(reason: Reason) -> Self {
        Self {
            reason,
            detail: None,
        }
    }

    pub fn with(reason: Reason, detail: impl std::fmt::Display) -> Self {
        Self {
            reason,
            detail: Some(detail.to_string()),
        }
    }
}

/// A rectangle in physical pixels relative to the window's client area.
#[cfg_attr(not(all(windows, feature = "dev-lan")), allow(dead_code))]
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

/// Application state shared by the commands: the running sessions, by
/// session ID (`docs/stage2-client-design.md` §8).
#[derive(Default)]
pub struct Client {
    #[cfg(all(windows, feature = "dev-lan"))]
    pub sessions: Mutex<HashMap<SessionId, crate::session::Active>>,
}

#[tauri::command]
pub async fn connect(
    app: tauri::AppHandle,
    state: tauri::State<'_, Client>,
    host: String,
    code: String,
    view_only: bool,
) -> Result<String, Failure> {
    #[cfg(all(windows, feature = "dev-lan"))]
    {
        // Stage 2 shows one session at a time (milestones 2.6); the session
        // code itself does not assume it.
        if !state.sessions.lock().map_err(internal)?.is_empty() {
            return Err(Failure::new(Reason::AlreadyConnected));
        }
        let id = crate::dev_lan::connect(app, &host, &code, view_only).await?;
        Ok(session_hex(&id))
    }
    #[cfg(not(all(windows, feature = "dev-lan")))]
    {
        let _ = (app, state, host, code, view_only);
        Err(Failure::new(if cfg!(windows) {
            Reason::UnsupportedBuild
        } else {
            Reason::UnsupportedPlatform
        }))
    }
}

#[tauri::command]
pub async fn disconnect(state: tauri::State<'_, Client>, session: String) -> Result<(), Failure> {
    #[cfg(all(windows, feature = "dev-lan"))]
    {
        let id = parse_session(&session)?;
        let active = state.sessions.lock().map_err(internal)?.remove(&id);
        if let Some(a) = active {
            a.hang_up().await;
        }
    }
    #[cfg(not(all(windows, feature = "dev-lan")))]
    let _ = (state, session);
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
    #[cfg(all(windows, feature = "dev-lan"))]
    {
        let id = parse_session(&session)?;
        app.run_on_main_thread(move || crate::video::set_overlay(id, &rects))
            .map_err(internal)?;
    }
    #[cfg(not(all(windows, feature = "dev-lan")))]
    let _ = (app, session, rects);
    Ok(())
}

/// Gives keyboard focus to the session's video so keys go to its remote
/// computer.
#[tauri::command]
pub fn focus_video(app: tauri::AppHandle, session: String) -> Result<(), Failure> {
    #[cfg(all(windows, feature = "dev-lan"))]
    {
        let id = parse_session(&session)?;
        app.run_on_main_thread(move || crate::video::focus(id))
            .map_err(internal)?;
    }
    #[cfg(not(all(windows, feature = "dev-lan")))]
    let _ = (app, session);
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
    #[cfg(all(windows, feature = "dev-lan"))]
    {
        use rapport_protocol::v1::QualityMode;
        let id = parse_session(&session)?;
        let mode = match mode.as_str() {
            "auto" => QualityMode::QualityAuto,
            "clarity" => QualityMode::QualityClarity,
            "smooth" => QualityMode::QualitySmooth,
            _ => return Err(Failure::with(Reason::Internal, "unknown quality mode")),
        };
        if let Some(a) = state.sessions.lock().map_err(internal)?.get(&id) {
            a.send(crate::session::ToNet::Quality(mode));
        }
    }
    #[cfg(not(all(windows, feature = "dev-lan")))]
    let _ = (state, session, mode);
    Ok(())
}

/// A session ID as the UI sees it: 32 lowercase hex digits, opaque there.
#[cfg(all(windows, feature = "dev-lan"))]
pub fn session_hex(id: &SessionId) -> String {
    to_hex(id.as_bytes())
}

#[cfg(all(windows, feature = "dev-lan"))]
fn parse_session(s: &str) -> Result<SessionId, Failure> {
    from_hex(s)
        .and_then(|b| SessionId::from_bytes(&b).ok())
        .ok_or_else(|| Failure::with(Reason::Internal, "malformed session id"))
}

#[cfg_attr(not(all(windows, feature = "dev-lan")), allow(dead_code))]
fn to_hex(bytes: &[u8; 16]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Exactly 32 hex digits (either case); anything else is refused.
#[cfg_attr(not(all(windows, feature = "dev-lan")), allow(dead_code))]
fn from_hex(s: &str) -> Option<[u8; 16]> {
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

#[cfg_attr(not(all(windows, feature = "dev-lan")), allow(dead_code))]
pub fn internal(e: impl std::fmt::Display) -> Failure {
    Failure::with(Reason::Internal, e)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Reason; 11] = [
        Reason::Hangup,
        Reason::SessionLost,
        Reason::ConnectionLost,
        Reason::Security,
        Reason::PairingFailed,
        Reason::WrongPairingCode,
        Reason::AgentUnreachable,
        Reason::UnsupportedBuild,
        Reason::UnsupportedPlatform,
        Reason::AlreadyConnected,
        Reason::Internal,
    ];

    fn code(r: Reason) -> String {
        serde_json::to_value(r)
            .expect("serializes")
            .as_str()
            .expect("a string")
            .to_owned()
    }

    #[test]
    fn reasons_serialize_as_kebab_case_codes() {
        assert_eq!(code(Reason::PairingFailed), "pairing-failed");
        assert_eq!(code(Reason::Hangup), "hangup");
    }

    /// The UI shows `end-reason-<code>`; every code needs a message in
    /// every shipped language (AGENTS.md "多语言").
    #[test]
    fn every_reason_has_a_message_in_each_locale() {
        let locales = [
            ("en", include_str!("../../../../locales/en/client.ftl")),
            (
                "zh-CN",
                include_str!("../../../../locales/zh-CN/client.ftl"),
            ),
        ];
        for (locale, ftl) in locales {
            for r in ALL {
                let id = format!("\nend-reason-{} =", code(r));
                assert!(ftl.contains(&id), "{locale} is missing{id}");
            }
        }
    }

    #[test]
    fn failure_serializes_reason_and_detail() {
        let v = serde_json::to_value(Failure::with(Reason::Security, "bad fingerprint"))
            .expect("serializes");
        assert_eq!(v["reason"], "security");
        assert_eq!(v["detail"], "bad fingerprint");
        let v = serde_json::to_value(Failure::new(Reason::Internal)).expect("serializes");
        assert!(v["detail"].is_null());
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
}
