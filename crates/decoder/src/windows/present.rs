//! Presents decoded NV12 frames in a window: D3D11 Video Processor converts
//! NV12 (BT.709 studio range) to BGRA and scales into a flip-model
//! swapchain sized to the window's client area, letterboxed (`crate::fit`).

use super::mf::DecodedFrame;
use crate::DecoderError;
use std::collections::HashMap;
use std::mem::ManuallyDrop;
use windows::Win32::Foundation::{HWND, RECT};
use windows::Win32::Graphics::Direct3D11::{
    D3D11_TEX2D_VPIV, D3D11_TEX2D_VPOV, D3D11_TEXTURE2D_DESC, D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
    D3D11_VIDEO_PROCESSOR_CONTENT_DESC, D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC,
    D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC_0, D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC,
    D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC_0, D3D11_VIDEO_PROCESSOR_STREAM,
    D3D11_VIDEO_USAGE_OPTIMAL_SPEED, D3D11_VPIV_DIMENSION_TEXTURE2D,
    D3D11_VPOV_DIMENSION_TEXTURE2D, ID3D11Device, ID3D11Texture2D, ID3D11VideoContext,
    ID3D11VideoContext1, ID3D11VideoDevice, ID3D11VideoProcessor, ID3D11VideoProcessorEnumerator,
    ID3D11VideoProcessorInputView,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_ALPHA_MODE_IGNORE, DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709,
    DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P709, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_RATIONAL,
    DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    DXGI_PRESENT, DXGI_SCALING_STRETCH, DXGI_SWAP_CHAIN_DESC1, DXGI_SWAP_CHAIN_FLAG,
    DXGI_SWAP_EFFECT_FLIP_DISCARD, DXGI_USAGE_RENDER_TARGET_OUTPUT, IDXGIDevice, IDXGIFactory2,
    IDXGISwapChain1,
};
use windows::Win32::UI::WindowsAndMessaging::GetClientRect;
use windows::core::Interface;

fn p(context: &'static str) -> impl Fn(windows::core::Error) -> DecoderError {
    move |e| DecoderError::Present(format!("{context}: {e}"))
}

/// Video Processor state, rebuilt when the video or window size changes.
struct Processor {
    video: (u32, u32),
    window: (u32, u32),
    en: ID3D11VideoProcessorEnumerator,
    vp: ID3D11VideoProcessor,
    views: HashMap<(usize, u32), ID3D11VideoProcessorInputView>,
}

pub struct Presenter {
    hwnd: HWND,
    vdev: ID3D11VideoDevice,
    vctx: ID3D11VideoContext,
    swap: IDXGISwapChain1,
    swap_size: (u32, u32),
    proc_: Option<Processor>,
}

fn client_size(hwnd: HWND) -> (u32, u32) {
    let mut r = RECT::default();
    // SAFETY: out-pointer to a local.
    if unsafe { GetClientRect(hwnd, &mut r) }.is_err() {
        return (1, 1);
    }
    (
        ((r.right - r.left).max(1)) as u32,
        ((r.bottom - r.top).max(1)) as u32,
    )
}

impl Presenter {
    /// `device` must be the decoder's device.
    pub fn new(device: &ID3D11Device, hwnd: HWND) -> Result<Self, DecoderError> {
        let size = client_size(hwnd);
        // SAFETY: D3D11/DXGI object creation on our device for our window.
        unsafe {
            let vdev: ID3D11VideoDevice = device.cast().map_err(p("ID3D11VideoDevice"))?;
            let vctx: ID3D11VideoContext = device
                .GetImmediateContext()
                .map_err(p("GetImmediateContext"))?
                .cast()
                .map_err(p("ID3D11VideoContext"))?;
            let factory: IDXGIFactory2 = device
                .cast::<IDXGIDevice>()
                .map_err(p("IDXGIDevice"))?
                .GetAdapter()
                .map_err(p("GetAdapter"))?
                .GetParent()
                .map_err(p("GetParent"))?;
            let desc = DXGI_SWAP_CHAIN_DESC1 {
                Width: size.0,
                Height: size.1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
                BufferCount: 2,
                Scaling: DXGI_SCALING_STRETCH,
                SwapEffect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
                AlphaMode: DXGI_ALPHA_MODE_IGNORE,
                ..Default::default()
            };
            let swap = factory
                .CreateSwapChainForHwnd(device, hwnd, &desc, None, None)
                .map_err(p("CreateSwapChainForHwnd"))?;
            Ok(Self {
                hwnd,
                vdev,
                vctx,
                swap,
                swap_size: size,
                proc_: None,
            })
        }
    }

    /// Size of the area the video is drawn into (for mouse mapping).
    pub fn window_size(&self) -> (u32, u32) {
        self.swap_size
    }

    fn ensure(&mut self, video: (u32, u32)) -> Result<(), DecoderError> {
        let window = client_size(self.hwnd);
        if window != self.swap_size {
            self.proc_ = None; // views reference the old buffers
            // SAFETY: no outstanding references to the back buffers.
            unsafe {
                self.swap
                    .ResizeBuffers(
                        0,
                        window.0,
                        window.1,
                        DXGI_FORMAT_B8G8R8A8_UNORM,
                        DXGI_SWAP_CHAIN_FLAG(0),
                    )
                    .map_err(p("ResizeBuffers"))?;
            }
            self.swap_size = window;
        }
        if self
            .proc_
            .as_ref()
            .is_some_and(|pr| pr.video == video && pr.window == window)
        {
            return Ok(());
        }
        // SAFETY: video processor creation and configuration.
        unsafe {
            let rate = DXGI_RATIONAL {
                Numerator: 60,
                Denominator: 1,
            };
            let cd = D3D11_VIDEO_PROCESSOR_CONTENT_DESC {
                InputFrameFormat: D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
                InputFrameRate: rate,
                InputWidth: video.0,
                InputHeight: video.1,
                OutputFrameRate: rate,
                OutputWidth: window.0,
                OutputHeight: window.1,
                Usage: D3D11_VIDEO_USAGE_OPTIMAL_SPEED,
            };
            let en = self
                .vdev
                .CreateVideoProcessorEnumerator(&cd)
                .map_err(p("CreateVideoProcessorEnumerator"))?;
            let vp = self
                .vdev
                .CreateVideoProcessor(&en, 0)
                .map_err(p("CreateVideoProcessor"))?;
            let i = |v: u32| i32::try_from(v).unwrap_or(i32::MAX);
            let src = RECT {
                left: 0,
                top: 0,
                right: i(video.0),
                bottom: i(video.1),
            };
            let f = crate::fit(video, window);
            let dst = RECT {
                left: i(f.x),
                top: i(f.y),
                right: i(f.x + f.width),
                bottom: i(f.y + f.height),
            };
            let full = RECT {
                left: 0,
                top: 0,
                right: i(window.0),
                bottom: i(window.1),
            };
            self.vctx.VideoProcessorSetStreamFrameFormat(
                &vp,
                0,
                D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
            );
            self.vctx
                .VideoProcessorSetStreamAutoProcessingMode(&vp, 0, false);
            self.vctx
                .VideoProcessorSetStreamSourceRect(&vp, 0, true, Some(&src));
            self.vctx
                .VideoProcessorSetStreamDestRect(&vp, 0, true, Some(&dst));
            self.vctx
                .VideoProcessorSetOutputTargetRect(&vp, true, Some(&full));
            if let Ok(v1) = self.vctx.cast::<ID3D11VideoContext1>() {
                v1.VideoProcessorSetStreamColorSpace1(
                    &vp,
                    0,
                    DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P709,
                );
                v1.VideoProcessorSetOutputColorSpace1(&vp, DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709);
            }
            self.proc_ = Some(Processor {
                video,
                window,
                en,
                vp,
                views: HashMap::new(),
            });
        }
        Ok(())
    }

    /// Draws `frame` (of `video` size) and presents it. `vsync = false`
    /// presents immediately for the lowest latency.
    pub fn present(
        &mut self,
        frame: &DecodedFrame,
        video: (u32, u32),
        vsync: bool,
    ) -> Result<(), DecoderError> {
        self.ensure(video)?;
        let vdev = self.vdev.clone();
        let Some(pr) = self.proc_.as_mut() else {
            return Ok(());
        };
        let key = (frame.texture.as_raw() as usize, frame.slice);
        // SAFETY: views on textures of the same device; one stream; the
        // ManuallyDrop field is released exactly once.
        unsafe {
            if !pr.views.contains_key(&key) {
                let d = D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC {
                    FourCC: 0,
                    ViewDimension: D3D11_VPIV_DIMENSION_TEXTURE2D,
                    Anonymous: D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC_0 {
                        Texture2D: D3D11_TEX2D_VPIV {
                            MipSlice: 0,
                            ArraySlice: frame.slice,
                        },
                    },
                };
                let mut v = None;
                vdev.CreateVideoProcessorInputView(&frame.texture, &pr.en, &d, Some(&mut v))
                    .map_err(p("CreateVideoProcessorInputView"))?;
                if pr.views.len() > 64 {
                    pr.views.clear();
                }
                pr.views.insert(
                    key,
                    v.ok_or_else(|| DecoderError::Present("no input view".into()))?,
                );
            }
            let input = pr
                .views
                .get(&key)
                .cloned()
                .ok_or_else(|| DecoderError::Present("view missing".into()))?;
            let back: ID3D11Texture2D = self.swap.GetBuffer(0).map_err(p("GetBuffer"))?;
            let od = D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC {
                ViewDimension: D3D11_VPOV_DIMENSION_TEXTURE2D,
                Anonymous: D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC_0 {
                    Texture2D: D3D11_TEX2D_VPOV { MipSlice: 0 },
                },
            };
            let mut ov = None;
            vdev.CreateVideoProcessorOutputView(&back, &pr.en, &od, Some(&mut ov))
                .map_err(p("CreateVideoProcessorOutputView"))?;
            let ov = ov.ok_or_else(|| DecoderError::Present("no output view".into()))?;
            let streams = [D3D11_VIDEO_PROCESSOR_STREAM {
                Enable: true.into(),
                pInputSurface: ManuallyDrop::new(Some(input)),
                ..Default::default()
            }];
            let r = self.vctx.VideoProcessorBlt(&pr.vp, &ov, 0, &streams);
            let [mut s] = streams;
            ManuallyDrop::drop(&mut s.pInputSurface);
            r.map_err(p("VideoProcessorBlt"))?;
            self.swap
                .Present(u32::from(vsync), DXGI_PRESENT(0))
                .ok()
                .map_err(p("Present"))?;
        }
        Ok(())
    }

    /// Decoded frame size as the decoder reports it (may include alignment
    /// padding; pass the stream's real size to `present`).
    pub fn texture_size(frame: &DecodedFrame) -> (u32, u32) {
        let mut d = D3D11_TEXTURE2D_DESC::default();
        // SAFETY: GetDesc fills a plain struct.
        unsafe { frame.texture.GetDesc(&mut d) };
        (d.Width, d.Height)
    }
}
