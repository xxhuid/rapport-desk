//! Media Foundation hardware H.264 encoder (NVENC / Quick Sync / AMF MFTs).
//!
//! Hardware encoder MFTs are asynchronous: they announce `METransformNeedInput`
//! and `METransformHaveOutput` events instead of answering synchronously. We
//! drive them from the caller's thread: wait for a NeedInput, feed the frame,
//! then wait for the output that low-latency mode produces for it.

use super::convert::Converter;
use super::{ComResult, err};
use crate::{EncodedFrame, Encoder, EncoderBackend, EncoderConfig, EncoderError};
use std::mem::ManuallyDrop;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::LUID;
use windows::Win32::Graphics::Direct3D11::{ID3D11Device, ID3D11Multithread, ID3D11Texture2D};
use windows::Win32::Graphics::Dxgi::IDXGIDevice;
use windows::Win32::Media::MediaFoundation::{
    CODECAPI_AVEncCommonMeanBitRate, CODECAPI_AVEncCommonRateControlMode,
    CODECAPI_AVEncMPVDefaultBPictureCount, CODECAPI_AVEncMPVGOPSize,
    CODECAPI_AVEncVideoForceKeyFrame, CODECAPI_AVLowLatencyMode, ICodecAPI, IMF2DBuffer,
    IMFActivate, IMFAttributes, IMFDXGIDeviceManager, IMFMediaEventGenerator, IMFMediaType,
    IMFSample, IMFShutdown, IMFTransform, METransformHaveOutput, METransformNeedInput,
    MF_E_TRANSFORM_NEED_MORE_INPUT, MF_E_TRANSFORM_STREAM_CHANGE, MF_EVENT_FLAG_NO_WAIT,
    MF_LOW_LATENCY, MF_MT_AVG_BITRATE, MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE,
    MF_MT_MAJOR_TYPE, MF_MT_MPEG2_PROFILE, MF_MT_PIXEL_ASPECT_RATIO, MF_MT_SUBTYPE,
    MF_MT_VIDEO_NOMINAL_RANGE, MF_MT_YUV_MATRIX, MF_TRANSFORM_ASYNC_UNLOCK, MF_VERSION,
    MFCreateAttributes, MFCreateDXGIDeviceManager, MFCreateDXGISurfaceBuffer, MFCreateMediaType,
    MFCreateSample, MFMediaType_Video, MFNominalRange_16_235, MFSTARTUP_FULL,
    MFSampleExtension_CleanPoint, MFStartup, MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_ADAPTER_LUID,
    MFT_ENUM_FLAG_HARDWARE, MFT_ENUM_FLAG_SORTANDFILTER, MFT_FRIENDLY_NAME_Attribute,
    MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, MFT_MESSAGE_NOTIFY_END_OF_STREAM,
    MFT_MESSAGE_NOTIFY_END_STREAMING, MFT_MESSAGE_NOTIFY_START_OF_STREAM,
    MFT_MESSAGE_SET_D3D_MANAGER, MFT_OUTPUT_DATA_BUFFER, MFT_REGISTER_TYPE_INFO, MFTEnum2,
    MFTEnumEx, MFVideoFormat_H264, MFVideoFormat_NV12, MFVideoInterlace_Progressive,
    MFVideoTransferMatrix_BT709, eAVEncCommonRateControlMode_CBR, eAVEncH264VProfile_High,
};
use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoTaskMemFree};
use windows::Win32::System::Variant::{VARIANT, VARIANT_0, VARIANT_0_0, VARIANT_0_0_0, VT_UI4};
use windows::core::{Interface, PWSTR};

/// How long to wait for the hardware encoder before giving up on a frame.
const EVENT_TIMEOUT: Duration = Duration::from_millis(500);

fn startup() -> ComResult<()> {
    static STARTED: OnceLock<Result<(), String>> = OnceLock::new();
    STARTED
        .get_or_init(|| {
            // SAFETY: process-wide initialization; idempotent per thread for COM.
            unsafe {
                let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
                MFStartup(MF_VERSION, MFSTARTUP_FULL).map_err(|e| format!("MFStartup: {e}"))
            }
        })
        .clone()
}

fn u32_variant(v: u32) -> VARIANT {
    VARIANT {
        Anonymous: VARIANT_0 {
            Anonymous: ManuallyDrop::new(VARIANT_0_0 {
                vt: VT_UI4,
                wReserved1: 0,
                wReserved2: 0,
                wReserved3: 0,
                Anonymous: VARIANT_0_0_0 { ulVal: v },
            }),
        },
    }
}

fn pack(hi: u32, lo: u32) -> u64 {
    (u64::from(hi) << 32) | u64::from(lo)
}

/// The LUID of the adapter `device` was created on (the capture GPU).
fn adapter_luid(device: &ID3D11Device) -> Option<LUID> {
    let dxgi: IDXGIDevice = device.cast().ok()?;
    // SAFETY: plain COM getters on a live device.
    let desc = unsafe { dxgi.GetAdapter().ok()?.GetDesc().ok()? };
    Some(desc.AdapterLuid)
}

fn type_info() -> (MFT_REGISTER_TYPE_INFO, MFT_REGISTER_TYPE_INFO) {
    (
        MFT_REGISTER_TYPE_INFO {
            guidMajorType: MFMediaType_Video,
            guidSubtype: MFVideoFormat_NV12,
        },
        MFT_REGISTER_TYPE_INFO {
            guidMajorType: MFMediaType_Video,
            guidSubtype: MFVideoFormat_H264,
        },
    )
}

/// Takes ownership of an activate array returned by `MFTEnum*`.
///
/// # Safety
/// `list` must be null or a CoTaskMemAlloc'ed array of `count` entries.
unsafe fn take_list(list: *mut Option<IMFActivate>, count: u32) -> Vec<IMFActivate> {
    let mut out = Vec::new();
    if !list.is_null() {
        for i in 0..count as usize {
            // SAFETY: `count` initialized entries (caller); we take ownership
            // of each reference.
            if let Some(a) = unsafe { std::ptr::read(list.add(i)) } {
                out.push(a);
            }
        }
        // SAFETY: array allocated by MF with CoTaskMemAlloc (caller).
        unsafe { CoTaskMemFree(Some(list as *const _)) };
    }
    out
}

/// Hardware H.264 encoders (NV12 in, H.264 out) on the adapter `luid`,
/// best first (`MFTEnum2`, Windows 10 1703+).
///
/// On laptops with two GPUs the screen is usually captured on the
/// integrated one while the first encoder in the system list belongs to
/// the discrete one; that encoder cannot use the capture device (field
/// report: `ActivateObject` failed with E_UNEXPECTED on Iris Xe + RTX 4060).
fn encoders_on_adapter(luid: LUID) -> ComResult<Vec<IMFActivate>> {
    let (input, output) = type_info();
    let mut attrs: Option<IMFAttributes> = None;
    // SAFETY: out-pointer to a local.
    unsafe { MFCreateAttributes(&mut attrs, 1) }.map_err(err("MFCreateAttributes"))?;
    let attrs = attrs.ok_or_else(|| "no attribute store".to_string())?;
    let mut blob = [0u8; 8];
    blob[..4].copy_from_slice(&luid.LowPart.to_le_bytes());
    blob[4..].copy_from_slice(&luid.HighPart.to_le_bytes());
    // SAFETY: the blob is the LUID in memory layout, as MF expects.
    unsafe { attrs.SetBlob(&MFT_ENUM_ADAPTER_LUID, &blob) }.map_err(err("ADAPTER_LUID"))?;
    let mut list: *mut Option<IMFActivate> = std::ptr::null_mut();
    let mut count = 0u32;
    // SAFETY: out-pointers to locals; the array is taken over below.
    unsafe {
        MFTEnum2(
            MFT_CATEGORY_VIDEO_ENCODER,
            MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
            Some(&input),
            Some(&output),
            &attrs,
            &mut list,
            &mut count,
        )
    }
    .map_err(err("MFTEnum2"))?;
    // SAFETY: returned by MFTEnum2 above.
    Ok(unsafe { take_list(list, count) })
}

/// All hardware H.264 encoders (NV12 in, H.264 out), best first.
fn all_encoders() -> ComResult<Vec<IMFActivate>> {
    let (input, output) = type_info();
    let mut list: *mut Option<IMFActivate> = std::ptr::null_mut();
    let mut count = 0u32;
    // SAFETY: out-pointers to locals; the array is taken over below.
    unsafe {
        MFTEnumEx(
            MFT_CATEGORY_VIDEO_ENCODER,
            MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
            Some(&input),
            Some(&output),
            &mut list,
            &mut count,
        )
    }
    .map_err(err("MFTEnumEx"))?;
    // SAFETY: returned by MFTEnumEx above.
    Ok(unsafe { take_list(list, count) })
}

/// Candidates to try in order: the capture adapter's encoders first, then
/// the rest of the system's (an encoder on another GPU rarely works with
/// the capture device, but costs nothing to try).
fn hardware_encoders(device: &ID3D11Device) -> ComResult<Vec<IMFActivate>> {
    // Without the per-adapter list (older Windows) fall back to all.
    let mut list = adapter_luid(device)
        .and_then(|luid| encoders_on_adapter(luid).ok())
        .unwrap_or_default();
    let first_on_adapter = list.len();
    for a in all_encoders()? {
        let name = friendly_name(&a);
        if !list[..first_on_adapter]
            .iter()
            .any(|b| friendly_name(b) == name)
        {
            list.push(a);
        }
    }
    Ok(list)
}

fn friendly_name(a: &IMFActivate) -> String {
    let mut s = PWSTR::null();
    let mut len = 0u32;
    // SAFETY: the string is allocated by MF and freed below.
    if unsafe { a.GetAllocatedString(&MFT_FRIENDLY_NAME_Attribute, &mut s, &mut len) }.is_err() {
        return "unknown hardware encoder".into();
    }
    // SAFETY: valid NUL-terminated string from GetAllocatedString.
    let name = unsafe { s.to_string() }.unwrap_or_default();
    // SAFETY: allocated with CoTaskMemAlloc by MF.
    unsafe { CoTaskMemFree(Some(s.0 as *const _)) };
    name
}

pub struct MfEncoder {
    name: String,
    cfg: EncoderConfig,
    transform: IMFTransform,
    events: IMFMediaEventGenerator,
    codec_api: Option<ICodecAPI>,
    converter: Converter,
    _manager: IMFDXGIDeviceManager,
    /// Kept to shut the transform down on drop (see `Drop`).
    activate: IMFActivate,
    need_input: u32,
    frame_index: u64,
    /// Capture times of frames fed but not yet output, oldest first.
    in_flight: std::collections::VecDeque<(Instant, Instant)>,
}

impl MfEncoder {
    pub fn new(
        device: &ID3D11Device,
        in_size: (u32, u32),
        cfg: EncoderConfig,
    ) -> Result<Self, EncoderError> {
        Self::create(device, in_size, cfg).map_err(EncoderError::Failed)
    }

    /// Tries each candidate encoder until one works with `device`.
    fn create(device: &ID3D11Device, in_size: (u32, u32), cfg: EncoderConfig) -> ComResult<Self> {
        startup()?;
        let candidates = hardware_encoders(device)?;
        if candidates.is_empty() {
            return Err("no hardware H.264 encoder".into());
        }
        let mut reasons = Vec::new();
        for activate in candidates {
            let name = friendly_name(&activate);
            match Self::create_with(&activate, name.clone(), device, in_size, cfg.clone()) {
                Ok(e) => return Ok(e),
                Err(e) => {
                    // SAFETY: releases what a failed activation may hold.
                    let _ = unsafe { activate.ShutdownObject() };
                    reasons.push(format!("{name}: {e}"));
                }
            }
        }
        Err(reasons.join("; "))
    }

    fn create_with(
        activate: &IMFActivate,
        name: String,
        device: &ID3D11Device,
        in_size: (u32, u32),
        cfg: EncoderConfig,
    ) -> ComResult<Self> {
        // SAFETY: activation of an enumerated MFT.
        let transform: IMFTransform =
            unsafe { activate.ActivateObject() }.map_err(err("ActivateObject"))?;

        // Async hardware MFTs must be unlocked before use.
        // SAFETY: attribute store of the transform.
        unsafe {
            let attrs = transform.GetAttributes().map_err(err("GetAttributes"))?;
            attrs
                .SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1)
                .map_err(err("ASYNC_UNLOCK"))?;
            let _ = attrs.SetUINT32(&MF_LOW_LATENCY, 1);
        }

        // The MFT uses our D3D11 device from its own threads: enable the
        // device's internal locking, then hand it over via a device manager.
        if let Ok(mt) = device.cast::<ID3D11Multithread>() {
            // SAFETY: plain setter.
            unsafe {
                let _ = mt.SetMultithreadProtected(true);
            }
        }
        let mut token = 0u32;
        let mut manager: Option<IMFDXGIDeviceManager> = None;
        // SAFETY: out-pointers to locals.
        unsafe { MFCreateDXGIDeviceManager(&mut token, &mut manager) }
            .map_err(err("MFCreateDXGIDeviceManager"))?;
        let manager = manager.ok_or_else(|| "no device manager".to_string())?;
        // SAFETY: device and token from the calls above.
        unsafe { manager.ResetDevice(device, token) }.map_err(err("ResetDevice"))?;
        // SAFETY: SET_D3D_MANAGER takes the manager pointer as its parameter.
        unsafe { transform.ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, manager.as_raw() as usize) }
            .map_err(err("SET_D3D_MANAGER"))?;

        // Encoder settings must be applied before the media types: NVENC
        // ignores GOP size and B-frame count set afterwards (measured).
        let codec_api = transform.cast::<ICodecAPI>().ok();
        if let Some(api) = &codec_api {
            // SAFETY: SetValue with VT_UI4 variants; unsupported knobs are
            // optional, so failures are ignored.
            unsafe {
                let _ = api.SetValue(&CODECAPI_AVLowLatencyMode, &u32_variant(1));
                let _ = api.SetValue(
                    &CODECAPI_AVEncCommonRateControlMode,
                    &u32_variant(eAVEncCommonRateControlMode_CBR.0 as u32),
                );
                let _ = api.SetValue(
                    &CODECAPI_AVEncCommonMeanBitRate,
                    &u32_variant(cfg.bitrate_kbps.saturating_mul(1000)),
                );
                let _ = api.SetValue(&CODECAPI_AVEncMPVDefaultBPictureCount, &u32_variant(0));
                let gop = cfg.fps.saturating_mul(cfg.keyframe_interval_s.max(1));
                let _ = api.SetValue(&CODECAPI_AVEncMPVGOPSize, &u32_variant(gop));
            }
        }

        // Encoders take the output type first, then the input type.
        // SAFETY: media type construction; all keys are standard MF attributes.
        unsafe {
            let out = MFCreateMediaType().map_err(err("MFCreateMediaType"))?;
            out.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
                .map_err(err("major type"))?;
            out.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264)
                .map_err(err("subtype"))?;
            out.SetUINT32(&MF_MT_AVG_BITRATE, cfg.bitrate_kbps.saturating_mul(1000))
                .map_err(err("bitrate"))?;
            set_common(&out, &cfg)?;
            out.SetUINT32(&MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_High.0 as u32)
                .map_err(err("profile"))?;
            transform
                .SetOutputType(0, &out, 0)
                .map_err(err("SetOutputType"))?;

            let inp = MFCreateMediaType().map_err(err("MFCreateMediaType"))?;
            inp.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
                .map_err(err("major type"))?;
            inp.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_NV12)
                .map_err(err("subtype"))?;
            set_common(&inp, &cfg)?;
            transform
                .SetInputType(0, &inp, 0)
                .map_err(err("SetInputType"))?;
        }

        let events: IMFMediaEventGenerator =
            transform.cast().map_err(err("IMFMediaEventGenerator"))?;
        // SAFETY: standard start-of-stream messages.
        unsafe {
            transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)
                .map_err(err("BEGIN_STREAMING"))?;
            transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)
                .map_err(err("START_OF_STREAM"))?;
        }

        let converter = Converter::new(device, in_size, (cfg.width, cfg.height), cfg.fps)?;
        Ok(Self {
            name,
            cfg,
            transform,
            events,
            codec_api,
            converter,
            _manager: manager,
            activate: activate.clone(),
            need_input: 0,
            frame_index: 0,
            in_flight: Default::default(),
        })
    }

    /// Handles one queued event. `wait` blocks until an event arrives.
    /// Returns an output frame if the event delivered one.
    fn pump(&mut self, wait: bool) -> ComResult<Option<Option<EncodedFrame>>> {
        let flags = if wait {
            Default::default()
        } else {
            MF_EVENT_FLAG_NO_WAIT
        };
        // SAFETY: event queue of the transform.
        let ev = match unsafe { self.events.GetEvent(flags) } {
            Ok(ev) => ev,
            Err(_) if !wait => return Ok(None), // queue empty
            Err(e) => return Err(format!("GetEvent: {e}")),
        };
        // SAFETY: plain getter.
        let ty = unsafe { ev.GetType() }.map_err(err("GetType"))?;
        if ty == METransformNeedInput.0 as u32 {
            self.need_input += 1;
            Ok(Some(None))
        } else if ty == METransformHaveOutput.0 as u32 {
            Ok(Some(self.take_output()?))
        } else {
            Ok(Some(None))
        }
    }

    fn take_output(&mut self) -> ComResult<Option<EncodedFrame>> {
        let mut buf = [MFT_OUTPUT_DATA_BUFFER::default()];
        let mut status = 0u32;
        // SAFETY: hardware MFTs allocate output samples themselves.
        let r = unsafe { self.transform.ProcessOutput(0, &mut buf, &mut status) };
        let [mut b] = buf;
        // SAFETY: each ManuallyDrop field is taken or dropped exactly once.
        let sample = unsafe { ManuallyDrop::take(&mut b.pSample) };
        unsafe { ManuallyDrop::drop(&mut b.pEvents) };
        match r {
            Ok(()) => {}
            Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                // Renegotiate: accept the first type the encoder offers.
                // SAFETY: standard renegotiation sequence.
                unsafe {
                    let t = self
                        .transform
                        .GetOutputAvailableType(0, 0)
                        .map_err(err("GetOutputAvailableType"))?;
                    self.transform
                        .SetOutputType(0, &t, 0)
                        .map_err(err("SetOutputType(renegotiate)"))?;
                }
                return Ok(None);
            }
            Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => return Ok(None),
            Err(e) => return Err(format!("ProcessOutput: {e}")),
        }
        let Some(sample) = sample else {
            return Ok(None);
        };
        let (data, keyframe) = read_sample(&sample)?;
        let (captured_at, started) = self
            .in_flight
            .pop_front()
            .unwrap_or((Instant::now(), Instant::now()));
        Ok(Some(EncodedFrame {
            data,
            keyframe,
            captured_at,
            encode_time: started.elapsed(),
        }))
    }

    fn encode_texture(
        &mut self,
        tex: &ID3D11Texture2D,
        captured_at: Instant,
        force_keyframe: bool,
    ) -> ComResult<Option<EncodedFrame>> {
        let started = Instant::now();
        let mut ready: Option<EncodedFrame> = None;
        // Drain whatever the encoder already announced.
        while let Some(r) = self.pump(false)? {
            if let Some(f) = r {
                ready = Some(f);
            }
        }
        // Wait until the encoder accepts input.
        let deadline = Instant::now() + EVENT_TIMEOUT;
        while self.need_input == 0 {
            if Instant::now() > deadline {
                return Err("hardware encoder did not request input in time".into());
            }
            if let Some(Some(f)) = self.pump(true)? {
                ready = Some(f);
            }
        }

        let nv12 = self.converter.convert(tex)?;
        let sample = make_sample(&nv12, self.frame_index, self.cfg.fps)?;
        if force_keyframe && let Some(api) = &self.codec_api {
            // SAFETY: SetValue with a VT_UI4 variant.
            unsafe {
                let _ = api.SetValue(&CODECAPI_AVEncVideoForceKeyFrame, &u32_variant(1));
            }
        }
        // SAFETY: sample built from a texture on the encoder's device.
        unsafe { self.transform.ProcessInput(0, &sample, 0) }.map_err(err("ProcessInput"))?;
        self.need_input -= 1;
        self.frame_index += 1;
        self.in_flight.push_back((captured_at, started));

        if ready.is_some() {
            return Ok(ready);
        }
        // Low-latency mode produces this frame's output next; wait for it,
        // but stop early if the encoder asks for more input first.
        let deadline = Instant::now() + EVENT_TIMEOUT;
        while Instant::now() < deadline {
            match self.pump(true)? {
                Some(Some(f)) => return Ok(Some(f)),
                Some(None) if self.need_input > 0 && self.in_flight.len() > 1 => return Ok(None),
                _ => {}
            }
        }
        Ok(None)
    }
}

fn set_common(t: &IMFMediaType, cfg: &EncoderConfig) -> ComResult<()> {
    // SAFETY: setters on a media type we own.
    unsafe {
        t.SetUINT64(&MF_MT_FRAME_SIZE, pack(cfg.width, cfg.height))
            .map_err(err("frame size"))?;
        t.SetUINT64(&MF_MT_FRAME_RATE, pack(cfg.fps.max(1), 1))
            .map_err(err("frame rate"))?;
        t.SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, pack(1, 1))
            .map_err(err("aspect"))?;
        t.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)
            .map_err(err("interlace"))?;
        let _ = t.SetUINT32(&MF_MT_VIDEO_NOMINAL_RANGE, MFNominalRange_16_235.0 as u32);
        let _ = t.SetUINT32(&MF_MT_YUV_MATRIX, MFVideoTransferMatrix_BT709.0 as u32);
    }
    Ok(())
}

fn make_sample(tex: &ID3D11Texture2D, index: u64, fps: u32) -> ComResult<IMFSample> {
    // SAFETY: wraps a D3D11 texture in an MF buffer; sets standard fields.
    unsafe {
        let buffer = MFCreateDXGISurfaceBuffer(&ID3D11Texture2D::IID, tex, 0, false)
            .map_err(err("MFCreateDXGISurfaceBuffer"))?;
        if let Ok(b2) = buffer.cast::<IMF2DBuffer>() {
            let len = b2
                .GetContiguousLength()
                .map_err(err("GetContiguousLength"))?;
            buffer
                .SetCurrentLength(len)
                .map_err(err("SetCurrentLength"))?;
        }
        let sample = MFCreateSample().map_err(err("MFCreateSample"))?;
        sample.AddBuffer(&buffer).map_err(err("AddBuffer"))?;
        let dur = 10_000_000 / i64::from(fps.max(1)); // 100 ns units
        sample
            .SetSampleTime(index as i64 * dur)
            .map_err(err("SetSampleTime"))?;
        sample
            .SetSampleDuration(dur)
            .map_err(err("SetSampleDuration"))?;
        Ok(sample)
    }
}

fn read_sample(sample: &IMFSample) -> ComResult<(Vec<u8>, bool)> {
    // SAFETY: lock/unlock pair on a contiguous buffer owned by the sample.
    unsafe {
        let keyframe = sample.GetUINT32(&MFSampleExtension_CleanPoint).unwrap_or(0) != 0;
        let buffer = sample
            .ConvertToContiguousBuffer()
            .map_err(err("ConvertToContiguousBuffer"))?;
        let mut ptr: *mut u8 = std::ptr::null_mut();
        let mut len = 0u32;
        buffer
            .Lock(&mut ptr, None, Some(&mut len))
            .map_err(err("Lock"))?;
        let data = std::slice::from_raw_parts(ptr, len as usize).to_vec();
        let _ = buffer.Unlock();
        Ok((data, keyframe))
    }
}

impl Drop for MfEncoder {
    /// Hardware MFTs run worker threads that hold the D3D device and their
    /// surfaces until shut down: merely releasing the interfaces can leak
    /// every session's encoder (field report: ~100 MB per reconnect on
    /// Intel Quick Sync). Whoever calls `ActivateObject` must call
    /// `ShutdownObject` (Media Foundation docs).
    fn drop(&mut self) {
        // SAFETY: end-of-stream messages, detaching the device manager and
        // shutdown, on the transform this encoder owns; errors only mean the
        // transform has less to clean up.
        unsafe {
            let _ = self
                .transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
            let _ = self
                .transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_END_STREAMING, 0);
            let _ = self
                .transform
                .ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, 0);
            if let Ok(sd) = self.transform.cast::<IMFShutdown>() {
                let _ = sd.Shutdown();
            }
            let _ = self.activate.ShutdownObject();
        }
    }
}

impl Encoder for MfEncoder {
    fn backend(&self) -> EncoderBackend {
        EncoderBackend::Hardware
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn config(&self) -> &EncoderConfig {
        &self.cfg
    }

    fn encode(
        &mut self,
        frame: &rapport_capture::Frame,
        force_keyframe: bool,
    ) -> Result<Option<EncodedFrame>, EncoderError> {
        let tex = frame
            .d3d11_texture()
            .ok_or_else(|| EncoderError::Failed("frame has no texture".into()))?;
        if (frame.width, frame.height) != self.converter.input_size() {
            return Err(EncoderError::Failed(format!(
                "input size changed to {}x{}; recreate the encoder",
                frame.width, frame.height
            )));
        }
        self.encode_texture(tex, frame.acquired_at, force_keyframe)
            .map_err(EncoderError::Failed)
    }

    fn set_bitrate(&mut self, kbps: u32) -> Result<(), EncoderError> {
        self.cfg.bitrate_kbps = kbps;
        if let Some(api) = &self.codec_api {
            // SAFETY: SetValue with a VT_UI4 variant.
            unsafe {
                api.SetValue(
                    &CODECAPI_AVEncCommonMeanBitRate,
                    &u32_variant(kbps.saturating_mul(1000)),
                )
            }
            .map_err(|e| EncoderError::Failed(format!("set bitrate: {e}")))?;
        }
        Ok(())
    }
}
