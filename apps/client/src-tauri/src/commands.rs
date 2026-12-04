//! Commands invoked from the web UI (contract: `apps/client/src/api.ts`).
//!
//! Nothing here returns user-visible text: failures carry a reason code that
//! the UI localizes, plus an optional technical detail for diagnosis.

use serde::{Deserialize, Serialize};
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

/// Application state shared by the commands.
#[derive(Default)]
pub struct Client {
    #[cfg(all(windows, feature = "dev-lan"))]
    pub active: Mutex<Option<crate::session::Active>>,
    #[cfg(not(all(windows, feature = "dev-lan")))]
    pub active: Mutex<Option<()>>,
}

#[tauri::command]
pub async fn connect(
    app: tauri::AppHandle,
    state: tauri::State<'_, Client>,
    host: String,
    code: String,
    view_only: bool,
) -> Result<(), Failure> {
    #[cfg(all(windows, feature = "dev-lan"))]
    {
        if state.active.lock().map_err(internal)?.is_some() {
            return Err(Failure::new(Reason::AlreadyConnected));
        }
        let active = crate::session::start(app, &host, &code, view_only).await?;
        *state.active.lock().map_err(internal)? = Some(active);
        Ok(())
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
pub async fn disconnect(state: tauri::State<'_, Client>) -> Result<(), Failure> {
    let active = state.active.lock().map_err(internal)?.take();
    #[cfg(all(windows, feature = "dev-lan"))]
    if let Some(a) = active {
        a.hang_up().await;
    }
    #[cfg(not(all(windows, feature = "dev-lan")))]
    let _ = active;
    Ok(())
}

/// Web UI areas (the toolbar) that must stay visible above the video.
#[tauri::command]
pub fn set_overlay(app: tauri::AppHandle, rects: Vec<Rect>) -> Result<(), Failure> {
    if rects.len() > 16 {
        return Err(Failure::with(
            Reason::Internal,
            "too many overlay rectangles",
        ));
    }
    #[cfg(all(windows, feature = "dev-lan"))]
    app.run_on_main_thread(move || crate::video::set_overlay(&rects))
        .map_err(internal)?;
    #[cfg(not(all(windows, feature = "dev-lan")))]
    let _ = (app, rects);
    Ok(())
}

/// Gives keyboard focus to the video so keys go to the remote computer.
#[tauri::command]
pub fn focus_video(app: tauri::AppHandle) -> Result<(), Failure> {
    #[cfg(all(windows, feature = "dev-lan"))]
    app.run_on_main_thread(crate::video::focus)
        .map_err(internal)?;
    #[cfg(not(all(windows, feature = "dev-lan")))]
    let _ = app;
    Ok(())
}

/// Picture quality mode for the running session (`docs/milestones.md` 1.6):
/// "auto", "clarity" or "smooth".
#[tauri::command]
pub fn set_quality(state: tauri::State<'_, Client>, mode: String) -> Result<(), Failure> {
    #[cfg(all(windows, feature = "dev-lan"))]
    {
        use rapport_protocol::v1::QualityMode;
        let mode = match mode.as_str() {
            "auto" => QualityMode::QualityAuto,
            "clarity" => QualityMode::QualityClarity,
            "smooth" => QualityMode::QualitySmooth,
            _ => return Err(Failure::with(Reason::Internal, "unknown quality mode")),
        };
        if let Some(a) = state.active.lock().map_err(internal)?.as_ref() {
            a.send(crate::session::ToNet::Quality(mode));
        }
    }
    #[cfg(not(all(windows, feature = "dev-lan")))]
    let _ = (state, mode);
    Ok(())
}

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
    fn overlay_rect_deserializes_from_the_ui_shape() {
        let r: Rect =
            serde_json::from_str(r#"{"x":10,"y":0,"width":640,"height":36}"#).expect("parses");
        assert_eq!((r.x, r.y, r.width, r.height), (10, 0, 640, 36));
    }
}
