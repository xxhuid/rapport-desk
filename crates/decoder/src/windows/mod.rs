//! Windows: Media Foundation H.264 decoder (DXVA) + D3D11 swapchain presenter.

mod mf;
mod present;

pub use mf::{DecodedFrame, MfDecoder};
pub use present::Presenter;

use crate::DecoderError;
use windows::Win32::Foundation::HMODULE;
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
use windows::Win32::Graphics::Direct3D11::{
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_SDK_VERSION,
    D3D11CreateDevice, ID3D11Device, ID3D11Multithread,
};
use windows::core::Interface;

pub(crate) fn err(context: &'static str) -> impl Fn(windows::core::Error) -> String {
    move |e| format!("{context}: {e}")
}

/// Creates the D3D11 device shared by decoder and presenter. Video support
/// is required for DXVA; multithread protection because Media Foundation
/// uses the device from its own threads.
pub fn create_device() -> Result<ID3D11Device, DecoderError> {
    let mut device: Option<ID3D11Device> = None;
    // SAFETY: device creation with out-pointer to a local.
    unsafe {
        D3D11CreateDevice(
            None,
            D3D_DRIVER_TYPE_HARDWARE,
            HMODULE::default(),
            D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
            None,
            D3D11_SDK_VERSION,
            Some(&mut device),
            None,
            None,
        )
    }
    .map_err(|e| DecoderError::NoDecoder(format!("D3D11CreateDevice: {e}")))?;
    let device = device.ok_or_else(|| DecoderError::NoDecoder("no D3D11 device".into()))?;
    if let Ok(mt) = device.cast::<ID3D11Multithread>() {
        // SAFETY: plain setter.
        unsafe {
            let _ = mt.SetMultithreadProtected(true);
        }
    }
    Ok(device)
}
