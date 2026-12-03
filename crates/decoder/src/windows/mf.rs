//! Media Foundation H.264 decoder running on our D3D11 device (DXVA).
//!
//! The Microsoft H.264 decoder MFT is synchronous: feed one access unit,
//! then pull outputs until it needs more input. `MF_LOW_LATENCY` disables
//! frame reordering delay, which is safe because our encoder never uses
//! B-frames. Frame ids travel in the sample time.

use super::err;
use crate::DecoderError;
use std::mem::ManuallyDrop;
use std::sync::OnceLock;
use windows::Win32::Graphics::Direct3D11::{ID3D11Device, ID3D11Texture2D};
use windows::Win32::Media::MediaFoundation::{
    IMFActivate, IMFDXGIBuffer, IMFDXGIDeviceManager, IMFTransform, MF_E_TRANSFORM_NEED_MORE_INPUT,
    MF_E_TRANSFORM_STREAM_CHANGE, MF_LOW_LATENCY, MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE,
    MF_MT_INTERLACE_MODE, MF_MT_MAJOR_TYPE, MF_MT_MINIMUM_DISPLAY_APERTURE, MF_MT_SUBTYPE,
    MF_SA_D3D11_AWARE, MF_VERSION, MFCreateDXGIDeviceManager, MFCreateMediaType,
    MFCreateMemoryBuffer, MFCreateSample, MFMediaType_Video, MFSTARTUP_FULL, MFStartup,
    MFT_CATEGORY_VIDEO_DECODER, MFT_ENUM_FLAG_SORTANDFILTER, MFT_ENUM_FLAG_SYNCMFT,
    MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, MFT_MESSAGE_NOTIFY_START_OF_STREAM,
    MFT_MESSAGE_SET_D3D_MANAGER, MFT_OUTPUT_DATA_BUFFER, MFT_REGISTER_TYPE_INFO, MFTEnumEx,
    MFVideoFormat_H264, MFVideoFormat_NV12, MFVideoInterlace_Progressive,
};
use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoTaskMemFree};
use windows::core::Interface;

/// A decoded frame: an NV12 texture (often one slice of a texture array)
/// owned by the decoder's pool. Present it before decoding many more.
#[derive(Debug)]
pub struct DecodedFrame {
    pub texture: ID3D11Texture2D,
    pub slice: u32,
    pub id: u64,
}

fn startup() -> Result<(), DecoderError> {
    static STARTED: OnceLock<Result<(), String>> = OnceLock::new();
    STARTED
        .get_or_init(|| {
            // SAFETY: process-wide initialization.
            unsafe {
                let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
                MFStartup(MF_VERSION, MFSTARTUP_FULL).map_err(|e| format!("MFStartup: {e}"))
            }
        })
        .clone()
        .map_err(DecoderError::NoDecoder)
}

fn pack(a: u32, b: u32) -> u64 {
    (u64::from(a) << 32) | u64::from(b)
}

pub struct MfDecoder {
    mft: IMFTransform,
    _manager: IMFDXGIDeviceManager,
    hardware: bool,
}

impl MfDecoder {
    /// `width` x `height` is a hint; the decoder follows the stream.
    pub fn new(device: &ID3D11Device, width: u32, height: u32) -> Result<Self, DecoderError> {
        startup()?;
        Self::create(device, width, height).map_err(DecoderError::NoDecoder)
    }

    /// The picture size without alignment padding (the H.264 crop window),
    /// once the decoder has seen the stream. Pass this to the presenter.
    pub fn video_size(&self) -> Option<(u32, u32)> {
        // SAFETY: reads attributes of the current output type into locals.
        unsafe {
            let t = self.mft.GetOutputCurrentType(0).ok()?;
            // MFVideoArea: OffsetX, OffsetY (4 bytes each), then SIZE cx, cy.
            let mut area = [0u8; 16];
            let mut len = 0u32;
            if t.GetBlob(&MF_MT_MINIMUM_DISPLAY_APERTURE, &mut area, Some(&mut len))
                .is_ok()
                && len == 16
            {
                let cx = i32::from_le_bytes([area[8], area[9], area[10], area[11]]);
                let cy = i32::from_le_bytes([area[12], area[13], area[14], area[15]]);
                if cx > 0 && cy > 0 {
                    return Some((cx as u32, cy as u32));
                }
            }
            let packed = t.GetUINT64(&MF_MT_FRAME_SIZE).ok()?;
            Some(((packed >> 32) as u32, packed as u32))
        }
    }

    /// True if the decoder accepted our D3D11 device (DXVA hardware decode).
    pub fn is_hardware(&self) -> bool {
        self.hardware
    }

    fn create(device: &ID3D11Device, width: u32, height: u32) -> Result<Self, String> {
        // SAFETY: MFTEnumEx out-pointers to locals; the array is freed and
        // every entry taken exactly once.
        let activate: IMFActivate = unsafe {
            let input = MFT_REGISTER_TYPE_INFO {
                guidMajorType: MFMediaType_Video,
                guidSubtype: MFVideoFormat_H264,
            };
            let output = MFT_REGISTER_TYPE_INFO {
                guidMajorType: MFMediaType_Video,
                guidSubtype: MFVideoFormat_NV12,
            };
            let mut list: *mut Option<IMFActivate> = std::ptr::null_mut();
            let mut n = 0u32;
            MFTEnumEx(
                MFT_CATEGORY_VIDEO_DECODER,
                MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_SORTANDFILTER,
                Some(&input),
                Some(&output),
                &mut list,
                &mut n,
            )
            .map_err(err("MFTEnumEx"))?;
            let mut all: Vec<IMFActivate> = Vec::new();
            for i in 0..n as usize {
                if let Some(a) = std::ptr::read(list.add(i)) {
                    all.push(a);
                }
            }
            if !list.is_null() {
                CoTaskMemFree(Some(list as *const _));
            }
            all.into_iter()
                .next()
                .ok_or("no H.264 decoder MFT installed")?
        };
        // SAFETY: configuration of a freshly activated MFT.
        unsafe {
            let mft: IMFTransform = activate.ActivateObject().map_err(err("ActivateObject"))?;
            let attrs = mft.GetAttributes().map_err(err("GetAttributes"))?;
            let _ = attrs.SetUINT32(&MF_LOW_LATENCY, 1);
            let d3d_aware = attrs.GetUINT32(&MF_SA_D3D11_AWARE).unwrap_or(0) != 0;

            let mut token = 0u32;
            let mut manager: Option<IMFDXGIDeviceManager> = None;
            MFCreateDXGIDeviceManager(&mut token, &mut manager)
                .map_err(err("MFCreateDXGIDeviceManager"))?;
            let manager = manager.ok_or("no device manager")?;
            manager
                .ResetDevice(device, token)
                .map_err(err("ResetDevice"))?;
            let hardware = d3d_aware
                && mft
                    .ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, manager.as_raw() as usize)
                    .is_ok();

            let t = MFCreateMediaType().map_err(err("MFCreateMediaType"))?;
            t.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
                .map_err(err("major type"))?;
            t.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264)
                .map_err(err("subtype"))?;
            t.SetUINT64(&MF_MT_FRAME_SIZE, pack(width, height))
                .map_err(err("frame size"))?;
            t.SetUINT64(&MF_MT_FRAME_RATE, pack(60, 1))
                .map_err(err("frame rate"))?;
            t.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)
                .map_err(err("interlace"))?;
            mft.SetInputType(0, &t, 0).map_err(err("SetInputType"))?;
            let d = Self {
                mft,
                _manager: manager,
                hardware,
            };
            d.pick_nv12()?;
            d.mft
                .ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)
                .map_err(err("BEGIN_STREAMING"))?;
            d.mft
                .ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)
                .map_err(err("START_OF_STREAM"))?;
            Ok(d)
        }
    }

    fn pick_nv12(&self) -> Result<(), String> {
        // SAFETY: standard output type negotiation.
        unsafe {
            for i in 0..32 {
                let Ok(t) = self.mft.GetOutputAvailableType(0, i) else {
                    break;
                };
                if t.GetGUID(&MF_MT_SUBTYPE).map_err(err("GetGUID"))? == MFVideoFormat_NV12 {
                    return self
                        .mft
                        .SetOutputType(0, &t, 0)
                        .map_err(err("SetOutputType"));
                }
            }
        }
        Err("decoder offers no NV12 output".into())
    }

    /// Feeds one H.264 access unit (Annex-B) and returns the frames that
    /// became ready (usually exactly one).
    pub fn decode(
        &mut self,
        access_unit: &[u8],
        id: u64,
    ) -> Result<Vec<DecodedFrame>, DecoderError> {
        self.decode_inner(access_unit, id)
            .map_err(DecoderError::Decode)
    }

    fn decode_inner(&mut self, au: &[u8], id: u64) -> Result<Vec<DecodedFrame>, String> {
        let len = u32::try_from(au.len()).map_err(|_| "access unit too large")?;
        // SAFETY: MF buffer filled within its allocated length; the sample
        // and the output loop follow the documented MFT protocol.
        unsafe {
            let buf = MFCreateMemoryBuffer(len).map_err(err("MFCreateMemoryBuffer"))?;
            let mut ptr: *mut u8 = std::ptr::null_mut();
            buf.Lock(&mut ptr, None, None).map_err(err("Lock"))?;
            std::ptr::copy_nonoverlapping(au.as_ptr(), ptr, au.len());
            buf.Unlock().map_err(err("Unlock"))?;
            buf.SetCurrentLength(len).map_err(err("SetCurrentLength"))?;
            let sample = MFCreateSample().map_err(err("MFCreateSample"))?;
            sample.AddBuffer(&buf).map_err(err("AddBuffer"))?;
            sample
                .SetSampleTime(id as i64)
                .map_err(err("SetSampleTime"))?;
            sample
                .SetSampleDuration(1)
                .map_err(err("SetSampleDuration"))?;
            self.mft
                .ProcessInput(0, &sample, 0)
                .map_err(err("ProcessInput"))?;

            let mut out = Vec::new();
            for _ in 0..16 {
                let mut ob = [MFT_OUTPUT_DATA_BUFFER::default()];
                let mut status = 0u32;
                let r = self.mft.ProcessOutput(0, &mut ob, &mut status);
                let [mut b] = ob;
                let s = ManuallyDrop::take(&mut b.pSample);
                ManuallyDrop::drop(&mut b.pEvents);
                match r {
                    Ok(()) => {}
                    Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => break,
                    Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                        self.pick_nv12()?;
                        continue;
                    }
                    Err(e) => return Err(format!("ProcessOutput: {e}")),
                }
                let Some(s) = s else { continue };
                let frame_id = s.GetSampleTime().map_err(err("GetSampleTime"))? as u64;
                let mb = s.GetBufferByIndex(0).map_err(err("GetBufferByIndex"))?;
                let dx: IMFDXGIBuffer = mb
                    .cast()
                    .map_err(|_| "decoder output is not on the GPU (no DXVA)".to_string())?;
                let mut raw = std::ptr::null_mut();
                dx.GetResource(&ID3D11Texture2D::IID, &mut raw)
                    .map_err(err("GetResource"))?;
                let texture = ID3D11Texture2D::from_raw(raw);
                let slice = dx
                    .GetSubresourceIndex()
                    .map_err(err("GetSubresourceIndex"))?;
                out.push(DecodedFrame {
                    texture,
                    slice,
                    id: frame_id,
                });
            }
            Ok(out)
        }
    }
}
