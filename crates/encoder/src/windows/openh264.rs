//! OpenH264 software encoder, used when no hardware encoder works.
//!
//! Licensing: H.264 patent royalties are covered by Cisco only for Cisco's
//! own prebuilt binary, so we never compile OpenH264 from source. The DLL is
//! loaded at runtime and its SHA-256 must match an official Cisco release
//! (`openh264` crate, `from_blob_path`); see `docs/security.md` §7.3.
//!
//! Conversion and scaling still run on the GPU; only the NV12 result (1.5
//! bytes per pixel at the output size) is copied to system memory.

use super::convert::Converter;
use super::{ComResult, err};
use crate::{EncodedFrame, Encoder, EncoderBackend, EncoderConfig, EncoderError};
use openh264::OpenH264API;
use openh264::encoder::{
    BitRate, Encoder as H264Encoder, EncoderConfig as H264Config, FrameRate, FrameType,
    IntraFramePeriod, RateControlMode, UsageType,
};
use openh264::formats::YUVSlices;
use std::path::{Path, PathBuf};
use std::time::Instant;
use windows::Win32::Graphics::Direct3D11::{
    D3D11_CPU_ACCESS_READ, D3D11_MAP_READ, D3D11_MAPPED_SUBRESOURCE, D3D11_TEXTURE2D_DESC,
    D3D11_USAGE_STAGING, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
};
use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_NV12, DXGI_SAMPLE_DESC};

/// Official Cisco Windows x64 DLL names we look for, newest first.
const DLL_NAMES: [&str; 2] = ["openh264-2.7.0-win64.dll", "openh264-2.6.0-win64.dll"];

/// Where to look for the Cisco DLL: `RAPPORT_OPENH264_DLL` if set, otherwise
/// next to the executable.
pub fn default_dll_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("RAPPORT_OPENH264_DLL") {
        return Some(PathBuf::from(p));
    }
    let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    DLL_NAMES.iter().map(|n| dir.join(n)).find(|p| p.is_file())
}

/// Leave cores for capture, networking and the rest of the system.
fn encoder_threads() -> u16 {
    let n = std::thread::available_parallelism().map_or(2, |n| n.get());
    u16::try_from((n / 2).clamp(1, 4)).unwrap_or(1)
}

pub struct OpenH264Encoder {
    cfg: EncoderConfig,
    converter: Converter,
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    staging: ID3D11Texture2D,
    encoder: H264Encoder,
    y: Vec<u8>,
    u: Vec<u8>,
    v: Vec<u8>,
    out: Vec<u8>,
}

impl OpenH264Encoder {
    pub fn new(
        device: &ID3D11Device,
        in_size: (u32, u32),
        cfg: EncoderConfig,
        dll: &Path,
    ) -> Result<Self, EncoderError> {
        let api = OpenH264API::from_blob_path(dll)
            .map_err(|e| EncoderError::OpenH264Unavailable(format!("{}: {e}", dll.display())))?;
        let h264cfg = H264Config::new()
            .usage_type(UsageType::ScreenContentRealTime)
            .rate_control_mode(RateControlMode::Bitrate)
            .bitrate(BitRate::from_bps(cfg.bitrate_kbps.saturating_mul(1000)))
            .max_frame_rate(FrameRate::from_hz(cfg.fps.max(1) as f32))
            .intra_frame_period(IntraFramePeriod::from_num_frames(
                cfg.fps.saturating_mul(cfg.keyframe_interval_s.max(1)),
            ))
            // Never drop frames on its own: the sender decides the frame rate.
            .skip_frames(false)
            // Note: OpenH264 forces scene-change detection on in screen-content
            // mode (it overrides `scene_change_detect(false)`), so this path
            // can emit extra IDR frames on large screen changes (T1-3).
            // T1-3: single-threaded encoding took 40-117 ms per 1080p frame
            // during video playback.
            .num_threads(encoder_threads());
        let encoder = H264Encoder::with_api_config(api, h264cfg)
            .map_err(|e| EncoderError::Failed(format!("OpenH264 init: {e}")))?;
        Self::finish(device, in_size, cfg, encoder).map_err(EncoderError::Failed)
    }

    fn finish(
        device: &ID3D11Device,
        in_size: (u32, u32),
        cfg: EncoderConfig,
        encoder: H264Encoder,
    ) -> ComResult<Self> {
        let converter = Converter::new(device, in_size, (cfg.width, cfg.height), cfg.fps)?;
        let desc = D3D11_TEXTURE2D_DESC {
            Width: cfg.width,
            Height: cfg.height,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_NV12,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_STAGING,
            BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            MiscFlags: 0,
        };
        let mut staging: Option<ID3D11Texture2D> = None;
        // SAFETY: valid descriptor; out-pointer to a local.
        unsafe { device.CreateTexture2D(&desc, None, Some(&mut staging)) }
            .map_err(err("CreateTexture2D(staging NV12)"))?;
        let staging = staging.ok_or_else(|| "no staging texture".to_string())?;
        // SAFETY: plain getter.
        let context =
            unsafe { device.GetImmediateContext() }.map_err(err("GetImmediateContext"))?;
        let (w, h) = (cfg.width as usize, cfg.height as usize);
        Ok(Self {
            converter,
            device: device.clone(),
            context,
            staging,
            encoder,
            y: vec![0; w * h],
            u: vec![0; w / 2 * (h / 2)],
            v: vec![0; w / 2 * (h / 2)],
            out: Vec::new(),
            cfg,
        })
    }

    /// Copies the NV12 texture to memory as I420 planes (OpenH264's input).
    fn read_i420(&mut self, nv12: &ID3D11Texture2D) -> ComResult<()> {
        let (w, h) = (self.cfg.width as usize, self.cfg.height as usize);
        let ctx = &self.context;
        // SAFETY: same device, same size and format.
        unsafe { ctx.CopyResource(&self.staging, nv12) };
        let mut m = D3D11_MAPPED_SUBRESOURCE::default();
        // SAFETY: staging texture with CPU read access; unmapped below.
        unsafe { ctx.Map(&self.staging, 0, D3D11_MAP_READ, 0, Some(&mut m)) }
            .map_err(err("Map(NV12)"))?;
        let pitch = m.RowPitch as usize;
        let base = m.pData as *const u8;
        for row in 0..h {
            // SAFETY: an NV12 mapping holds `h` luma rows of `pitch` bytes
            // (pitch >= w) followed by h/2 interleaved chroma rows.
            let src = unsafe { std::slice::from_raw_parts(base.add(row * pitch), w) };
            self.y[row * w..row * w + w].copy_from_slice(src);
        }
        let (cw, ch) = (w / 2, h / 2);
        for row in 0..ch {
            // SAFETY: see above; the chroma plane starts at pitch * h.
            let src =
                unsafe { std::slice::from_raw_parts(base.add(pitch * h + row * pitch), cw * 2) };
            for (x, uv) in src.as_chunks::<2>().0.iter().enumerate() {
                self.u[row * cw + x] = uv[0];
                self.v[row * cw + x] = uv[1];
            }
        }
        // SAFETY: matches the Map above.
        unsafe { ctx.Unmap(&self.staging, 0) };
        Ok(())
    }
}

impl Encoder for OpenH264Encoder {
    fn backend(&self) -> EncoderBackend {
        EncoderBackend::OpenH264
    }

    fn name(&self) -> &str {
        "OpenH264 (Cisco binary)"
    }

    fn config(&self) -> &EncoderConfig {
        &self.cfg
    }

    fn encode(
        &mut self,
        frame: &rapport_capture::Frame,
        force_keyframe: bool,
    ) -> Result<Option<EncodedFrame>, EncoderError> {
        let started = Instant::now();
        let tex = frame
            .d3d11_texture()
            .ok_or_else(|| EncoderError::Failed("frame has no texture".into()))?;
        if (frame.width, frame.height) != self.converter.input_size() {
            return Err(EncoderError::Failed(format!(
                "input size changed to {}x{}; recreate the encoder",
                frame.width, frame.height
            )));
        }
        let _ = &self.device;
        let nv12 = self.converter.convert(tex).map_err(EncoderError::Failed)?;
        self.read_i420(&nv12).map_err(EncoderError::Failed)?;
        if force_keyframe {
            self.encoder.force_intra_frame();
        }
        let (w, h) = (self.cfg.width as usize, self.cfg.height as usize);
        let yuv = YUVSlices::new((&self.y, &self.u, &self.v), (w, h), (w, w / 2, w / 2));
        let bs = self
            .encoder
            .encode(&yuv)
            .map_err(|e| EncoderError::Failed(format!("OpenH264 encode: {e}")))?;
        let keyframe = matches!(bs.frame_type(), FrameType::IDR | FrameType::I);
        self.out.clear();
        bs.write_vec(&mut self.out);
        if self.out.is_empty() {
            return Ok(None);
        }
        Ok(Some(EncodedFrame {
            data: std::mem::take(&mut self.out),
            keyframe,
            captured_at: frame.acquired_at,
            encode_time: started.elapsed(),
        }))
    }

    fn set_bitrate(&mut self, kbps: u32) -> Result<(), EncoderError> {
        // The crate exposes no runtime bitrate setter; the new value applies
        // when the encoder is recreated. Hardware encoders adapt live.
        self.cfg.bitrate_kbps = kbps;
        Ok(())
    }
}
