//! Windows encoders: Media Foundation hardware encoder, OpenH264 fallback.

mod convert;
pub mod mf;
pub mod openh264;

use crate::{Encoder, EncoderConfig, EncoderError};
use windows::Win32::Graphics::Direct3D11::ID3D11Device;

pub(crate) type ComResult<T> = Result<T, String>;

/// Adds context to a Windows error: `.map_err(err("CreateTexture2D"))`.
pub(crate) fn err(context: &'static str) -> impl Fn(windows::core::Error) -> String {
    move |e| format!("{context}: {e}")
}

/// Which encoders [`create`] may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Preference {
    /// Hardware first, OpenH264 if no hardware encoder works.
    #[default]
    Auto,
    HardwareOnly,
    OpenH264Only,
}

/// Creates an encoder for frames of `in_size` produced on `device` (the
/// capturer's device). Every failure along the way is reported if nothing
/// works, so the log shows why hardware encoding was skipped.
pub fn create(
    device: &ID3D11Device,
    in_size: (u32, u32),
    cfg: EncoderConfig,
    pref: Preference,
) -> Result<Box<dyn Encoder>, EncoderError> {
    let mut reasons = Vec::new();
    if pref != Preference::OpenH264Only {
        match mf::MfEncoder::new(device, in_size, cfg.clone()) {
            Ok(e) => return Ok(Box::new(e)),
            Err(e) => reasons.push(format!("hardware: {e}")),
        }
    }
    if pref != Preference::HardwareOnly {
        match openh264::default_dll_path() {
            Some(dll) => match openh264::OpenH264Encoder::new(device, in_size, cfg, &dll) {
                Ok(e) => return Ok(Box::new(e)),
                Err(e) => reasons.push(format!("openh264: {e}")),
            },
            None => reasons.push(
                "openh264: Cisco DLL not found (set RAPPORT_OPENH264_DLL or place it next to the executable)".into(),
            ),
        }
    }
    Err(EncoderError::Failed(reasons.join("; ")))
}
