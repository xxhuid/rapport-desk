//! GPU color conversion and scaling: BGRA (capture) → NV12 (encoder input)
//! with the D3D11 Video Processor. Nothing touches system memory.
//!
//! Color: input is full-range sRGB, output is BT.709 studio range (16–235),
//! the format every H.264 decoder assumes by default; the encoder writes
//! matching VUI flags.

use super::{ComResult, err};
use std::collections::HashMap;
use windows::Win32::Foundation::RECT;
use windows::Win32::Graphics::Direct3D11::{
    D3D11_BIND_RENDER_TARGET, D3D11_TEX2D_VPIV, D3D11_TEX2D_VPOV, D3D11_TEXTURE2D_DESC,
    D3D11_USAGE_DEFAULT, D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE, D3D11_VIDEO_PROCESSOR_CONTENT_DESC,
    D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC, D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC_0,
    D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC, D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC_0,
    D3D11_VIDEO_PROCESSOR_STREAM, D3D11_VIDEO_USAGE_OPTIMAL_SPEED, D3D11_VPIV_DIMENSION_TEXTURE2D,
    D3D11_VPOV_DIMENSION_TEXTURE2D, ID3D11Device, ID3D11Texture2D, ID3D11VideoContext,
    ID3D11VideoContext1, ID3D11VideoDevice, ID3D11VideoProcessor, ID3D11VideoProcessorEnumerator,
    ID3D11VideoProcessorInputView, ID3D11VideoProcessorOutputView,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709, DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P709,
    DXGI_FORMAT_NV12, DXGI_RATIONAL, DXGI_SAMPLE_DESC,
};
use windows::core::Interface;

/// Number of NV12 output textures in rotation. The encoder may still be
/// reading one while the next frame is converted.
const OUTPUTS: usize = 4;
const MAX_CACHED_INPUT_VIEWS: usize = 8;

pub(crate) struct Converter {
    device: ID3D11Device,
    vdev: ID3D11VideoDevice,
    vctx: ID3D11VideoContext,
    enumerator: ID3D11VideoProcessorEnumerator,
    processor: ID3D11VideoProcessor,
    in_size: (u32, u32),
    out_size: (u32, u32),
    outputs: Vec<(ID3D11Texture2D, ID3D11VideoProcessorOutputView)>,
    next: usize,
    input_views: HashMap<usize, ID3D11VideoProcessorInputView>,
}

impl Converter {
    pub fn new(
        device: &ID3D11Device,
        in_size: (u32, u32),
        out_size: (u32, u32),
        fps: u32,
    ) -> ComResult<Self> {
        let vdev: ID3D11VideoDevice = device.cast().map_err(err("ID3D11VideoDevice"))?;
        // SAFETY: plain getter on a live device.
        let ctx = unsafe { device.GetImmediateContext() }.map_err(err("GetImmediateContext"))?;
        let vctx: ID3D11VideoContext = ctx.cast().map_err(err("ID3D11VideoContext"))?;
        let rate = DXGI_RATIONAL {
            Numerator: fps.max(1),
            Denominator: 1,
        };
        let desc = D3D11_VIDEO_PROCESSOR_CONTENT_DESC {
            InputFrameFormat: D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
            InputFrameRate: rate,
            InputWidth: in_size.0,
            InputHeight: in_size.1,
            OutputFrameRate: rate,
            OutputWidth: out_size.0,
            OutputHeight: out_size.1,
            Usage: D3D11_VIDEO_USAGE_OPTIMAL_SPEED,
        };
        // SAFETY: valid descriptor.
        let enumerator = unsafe { vdev.CreateVideoProcessorEnumerator(&desc) }
            .map_err(err("CreateVideoProcessorEnumerator"))?;
        // SAFETY: enumerator from the same device.
        let processor = unsafe { vdev.CreateVideoProcessor(&enumerator, 0) }
            .map_err(err("CreateVideoProcessor"))?;

        // SAFETY: configuration calls on objects we just created.
        unsafe {
            vctx.VideoProcessorSetStreamFrameFormat(
                &processor,
                0,
                D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
            );
            // No driver "enhancements" (denoise, edge enhancement): we want
            // the desktop pixels as they are.
            vctx.VideoProcessorSetStreamAutoProcessingMode(&processor, 0, false);
            let src = rect(0, 0, in_size.0, in_size.1);
            vctx.VideoProcessorSetStreamSourceRect(&processor, 0, true, Some(&src));
            let dst = letterbox(in_size, out_size);
            vctx.VideoProcessorSetStreamDestRect(&processor, 0, true, Some(&dst));
            let full = rect(0, 0, out_size.0, out_size.1);
            vctx.VideoProcessorSetOutputTargetRect(&processor, true, Some(&full));
            if let Ok(v1) = vctx.cast::<ID3D11VideoContext1>() {
                v1.VideoProcessorSetStreamColorSpace1(
                    &processor,
                    0,
                    DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709,
                );
                v1.VideoProcessorSetOutputColorSpace1(
                    &processor,
                    DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P709,
                );
            }
        }

        let mut c = Self {
            device: device.clone(),
            vdev,
            vctx,
            enumerator,
            processor,
            in_size,
            out_size,
            outputs: Vec::new(),
            next: 0,
            input_views: HashMap::new(),
        };
        for _ in 0..OUTPUTS {
            let t = c.create_output()?;
            c.outputs.push(t);
        }
        Ok(c)
    }

    pub fn input_size(&self) -> (u32, u32) {
        self.in_size
    }

    fn create_output(&self) -> ComResult<(ID3D11Texture2D, ID3D11VideoProcessorOutputView)> {
        let desc = D3D11_TEXTURE2D_DESC {
            Width: self.out_size.0,
            Height: self.out_size.1,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_NV12,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_DEFAULT,
            BindFlags: D3D11_BIND_RENDER_TARGET.0 as u32,
            CPUAccessFlags: 0,
            MiscFlags: 0,
        };
        let mut tex: Option<ID3D11Texture2D> = None;
        // SAFETY: valid descriptor, out-pointer to a local.
        unsafe { self.device.CreateTexture2D(&desc, None, Some(&mut tex)) }
            .map_err(err("CreateTexture2D(NV12)"))?;
        let tex = tex.ok_or_else(|| "CreateTexture2D(NV12) returned nothing".to_string())?;
        let vdesc = D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC {
            ViewDimension: D3D11_VPOV_DIMENSION_TEXTURE2D,
            Anonymous: D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC_0 {
                Texture2D: D3D11_TEX2D_VPOV { MipSlice: 0 },
            },
        };
        let mut view: Option<ID3D11VideoProcessorOutputView> = None;
        // SAFETY: texture and enumerator belong to this device.
        unsafe {
            self.vdev.CreateVideoProcessorOutputView(
                &tex,
                &self.enumerator,
                &vdesc,
                Some(&mut view),
            )
        }
        .map_err(err("CreateVideoProcessorOutputView"))?;
        let view = view.ok_or_else(|| "no output view".to_string())?;
        Ok((tex, view))
    }

    fn input_view(&mut self, tex: &ID3D11Texture2D) -> ComResult<ID3D11VideoProcessorInputView> {
        // The capture pool reuses a handful of textures; cache their views.
        // A cached view holds a reference to its texture, so the address
        // cannot be reused by a different texture while it is cached.
        let key = tex.as_raw() as usize;
        if let Some(v) = self.input_views.get(&key) {
            return Ok(v.clone());
        }
        if self.input_views.len() >= MAX_CACHED_INPUT_VIEWS {
            self.input_views.clear();
        }
        let desc = D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC {
            FourCC: 0,
            ViewDimension: D3D11_VPIV_DIMENSION_TEXTURE2D,
            Anonymous: D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC_0 {
                Texture2D: D3D11_TEX2D_VPIV {
                    MipSlice: 0,
                    ArraySlice: 0,
                },
            },
        };
        let mut view: Option<ID3D11VideoProcessorInputView> = None;
        // SAFETY: texture and enumerator belong to this device.
        unsafe {
            self.vdev
                .CreateVideoProcessorInputView(tex, &self.enumerator, &desc, Some(&mut view))
        }
        .map_err(err("CreateVideoProcessorInputView"))?;
        let view = view.ok_or_else(|| "no input view".to_string())?;
        self.input_views.insert(key, view.clone());
        Ok(view)
    }

    /// Converts (and scales) one BGRA texture; returns the NV12 texture.
    pub fn convert(&mut self, input: &ID3D11Texture2D) -> ComResult<ID3D11Texture2D> {
        let in_view = self.input_view(input)?;
        let (out_tex, out_view) = self.outputs[self.next].clone();
        self.next = (self.next + 1) % self.outputs.len();
        let stream = D3D11_VIDEO_PROCESSOR_STREAM {
            Enable: true.into(),
            pInputSurface: std::mem::ManuallyDrop::new(Some(in_view)),
            ..Default::default()
        };
        let streams = [stream];
        // SAFETY: views and processor belong to this device; one stream.
        let r = unsafe {
            self.vctx
                .VideoProcessorBlt(&self.processor, &out_view, 0, &streams)
        };
        // Release the input view reference we put into the stream struct.
        let [mut s] = streams;
        // SAFETY: taken exactly once; the struct is not used afterwards.
        unsafe { std::mem::ManuallyDrop::drop(&mut s.pInputSurface) };
        r.map_err(err("VideoProcessorBlt"))?;
        Ok(out_tex)
    }
}

fn rect(x: u32, y: u32, w: u32, h: u32) -> RECT {
    let i = |v: u32| i32::try_from(v).unwrap_or(i32::MAX);
    RECT {
        left: i(x),
        top: i(y),
        right: i(x + w),
        bottom: i(y + h),
    }
}

/// Largest rectangle with the input's aspect ratio centered in the output.
fn letterbox(input: (u32, u32), output: (u32, u32)) -> RECT {
    let (iw, ih) = (u64::from(input.0.max(1)), u64::from(input.1.max(1)));
    let (ow, oh) = (u64::from(output.0), u64::from(output.1));
    let (w, h) = if ow * ih <= oh * iw {
        (ow, ow * ih / iw)
    } else {
        (oh * iw / ih, oh)
    };
    let (w, h) = (w as u32, h as u32);
    rect((output.0 - w) / 2, (output.1 - h) / 2, w, h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letterbox_same_aspect_fills_output() {
        let r = letterbox((3840, 2160), (1920, 1080));
        assert_eq!((r.left, r.top, r.right, r.bottom), (0, 0, 1920, 1080));
    }

    #[test]
    fn letterbox_wider_output_pillarboxes() {
        // 4:3 input into 16:9 output -> bars left and right.
        let r = letterbox((1600, 1200), (1920, 1080));
        assert_eq!((r.left, r.top, r.right, r.bottom), (240, 0, 1680, 1080));
    }
}
