//! Option A: Media Foundation H.264 decoder (DXVA hardware decoding on our
//! D3D11 device) -> D3D11 Video Processor (NV12 -> BGRA) -> flip-model
//! swapchain in a plain Win32 window. Frame ids ride in the sample time.
//!
//! Usage: decode-eval-native [seconds=30] [max-height=1080]

#[cfg(not(windows))]
fn main() {
    eprintln!("Windows-only spike");
}

#[cfg(windows)]
fn main() {
    if let Err(e) = win::run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(windows)]
mod win {
    use decode_eval_source::{Produced, SourceConfig, Stats, init_process, start};
    use std::collections::HashMap;
    use std::mem::ManuallyDrop;
    use std::sync::Arc;
    use std::sync::mpsc;
    use std::time::Duration;
    use windows::Win32::Foundation::{HMODULE, HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
    use windows::Win32::Graphics::Direct3D11::*;
    use windows::Win32::Graphics::Dxgi::Common::*;
    use windows::Win32::Graphics::Dxgi::*;
    use windows::Win32::Media::MediaFoundation::*;
    use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoTaskMemFree};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::*;
    use windows::core::{Interface, w};

    type Res<T> = Result<T, Box<dyn std::error::Error>>;

    extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        // SAFETY: standard window procedure forwarding.
        unsafe {
            if msg == WM_DESTROY {
                PostQuitMessage(0);
                return LRESULT(0);
            }
            DefWindowProcW(hwnd, msg, wp, lp)
        }
    }

    fn create_window() -> Res<HWND> {
        // SAFETY: plain Win32 window creation.
        unsafe {
            let inst = GetModuleHandleW(None)?;
            let class = w!("DecodeEvalNative");
            let wc = WNDCLASSW {
                lpfnWndProc: Some(wndproc),
                hInstance: inst.into(),
                lpszClassName: class,
                hCursor: LoadCursorW(None, IDC_ARROW)?,
                ..Default::default()
            };
            RegisterClassW(&wc);
            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE::default(),
                class,
                w!("Option A: Media Foundation + D3D11"),
                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                100,
                100,
                1600,
                900,
                None,
                None,
                Some(inst.into()),
                None,
            )?;
            Ok(hwnd)
        }
    }

    struct Decoder {
        mft: IMFTransform,
        _mgr: IMFDXGIDeviceManager,
    }

    fn pack(a: u32, b: u32) -> u64 {
        (u64::from(a) << 32) | u64::from(b)
    }

    impl Decoder {
        fn new(device: &ID3D11Device, w: u32, h: u32) -> Res<Self> {
            // SAFETY: Media Foundation setup on objects we own.
            unsafe {
                let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
                MFStartup(MF_VERSION, MFSTARTUP_FULL)?;
                let input = MFT_REGISTER_TYPE_INFO { guidMajorType: MFMediaType_Video, guidSubtype: MFVideoFormat_H264 };
                let output = MFT_REGISTER_TYPE_INFO { guidMajorType: MFMediaType_Video, guidSubtype: MFVideoFormat_NV12 };
                let mut list: *mut Option<IMFActivate> = std::ptr::null_mut();
                let mut n = 0u32;
                MFTEnumEx(
                    MFT_CATEGORY_VIDEO_DECODER,
                    MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_SORTANDFILTER,
                    Some(&input),
                    Some(&output),
                    &mut list,
                    &mut n,
                )?;
                if n == 0 {
                    return Err("no H.264 decoder MFT".into());
                }
                let act = std::ptr::read(list).ok_or("null activate")?;
                for i in 1..n as usize {
                    drop(std::ptr::read(list.add(i)));
                }
                CoTaskMemFree(Some(list as *const _));
                let mft: IMFTransform = act.ActivateObject()?;
                let attrs = mft.GetAttributes()?;
                attrs.SetUINT32(&MF_LOW_LATENCY, 1)?;
                let d3d_aware = attrs.GetUINT32(&MF_SA_D3D11_AWARE).unwrap_or(0) != 0;
                eprintln!("decoder D3D11-aware: {d3d_aware}");

                if let Ok(mt) = device.cast::<ID3D11Multithread>() {
                    let _ = mt.SetMultithreadProtected(true);
                }
                let mut token = 0u32;
                let mut mgr: Option<IMFDXGIDeviceManager> = None;
                MFCreateDXGIDeviceManager(&mut token, &mut mgr)?;
                let mgr = mgr.ok_or("no manager")?;
                mgr.ResetDevice(device, token)?;
                mft.ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, mgr.as_raw() as usize)?;

                let t = MFCreateMediaType()?;
                t.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
                t.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264)?;
                t.SetUINT64(&MF_MT_FRAME_SIZE, pack(w, h))?;
                t.SetUINT64(&MF_MT_FRAME_RATE, pack(60, 1))?;
                t.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)?;
                mft.SetInputType(0, &t, 0)?;
                let d = Self { mft, _mgr: mgr };
                d.pick_nv12()?;
                d.mft.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)?;
                d.mft.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)?;
                Ok(d)
            }
        }

        fn pick_nv12(&self) -> Res<()> {
            // SAFETY: standard output type negotiation.
            unsafe {
                for i in 0.. {
                    let t = self.mft.GetOutputAvailableType(0, i)?;
                    if t.GetGUID(&MF_MT_SUBTYPE)? == MFVideoFormat_NV12 {
                        self.mft.SetOutputType(0, &t, 0)?;
                        return Ok(());
                    }
                }
            }
            Err("decoder offers no NV12 output".into())
        }

        /// Feeds one access unit; returns decoded (texture, slice, id) frames.
        fn decode(&mut self, p: &Produced) -> Res<Vec<(ID3D11Texture2D, u32, u32)>> {
            // SAFETY: MF sample/buffer construction and the decode loop.
            unsafe {
                let buf = MFCreateMemoryBuffer(p.data.len() as u32)?;
                let mut ptr: *mut u8 = std::ptr::null_mut();
                buf.Lock(&mut ptr, None, None)?;
                std::ptr::copy_nonoverlapping(p.data.as_ptr(), ptr, p.data.len());
                buf.Unlock()?;
                buf.SetCurrentLength(p.data.len() as u32)?;
                let s = MFCreateSample()?;
                s.AddBuffer(&buf)?;
                s.SetSampleTime(i64::from(p.id))?;
                s.SetSampleDuration(1)?;
                self.mft.ProcessInput(0, &s, 0)?;

                let mut out = Vec::new();
                loop {
                    let mut ob = [MFT_OUTPUT_DATA_BUFFER::default()];
                    let mut status = 0u32;
                    let r = self.mft.ProcessOutput(0, &mut ob, &mut status);
                    let [mut b] = ob;
                    let sample = ManuallyDrop::take(&mut b.pSample);
                    ManuallyDrop::drop(&mut b.pEvents);
                    match r {
                        Ok(()) => {}
                        Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => break,
                        Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                            self.pick_nv12()?;
                            continue;
                        }
                        Err(e) => return Err(e.into()),
                    }
                    let Some(sample) = sample else { continue };
                    let id = sample.GetSampleTime()? as u32;
                    let mb = sample.GetBufferByIndex(0)?;
                    let dx: IMFDXGIBuffer = mb.cast()?;
                    let mut raw = std::ptr::null_mut();
                    dx.GetResource(&ID3D11Texture2D::IID, &mut raw)?;
                    let tex = ID3D11Texture2D::from_raw(raw);
                    let slice = dx.GetSubresourceIndex()?;
                    out.push((tex, slice, id));
                }
                Ok(out)
            }
        }
    }

    struct Renderer {
        vdev: ID3D11VideoDevice,
        vctx: ID3D11VideoContext,
        en: ID3D11VideoProcessorEnumerator,
        vp: ID3D11VideoProcessor,
        swap: IDXGISwapChain1,
        views: HashMap<(usize, u32), ID3D11VideoProcessorInputView>,
    }

    impl Renderer {
        fn new(device: &ID3D11Device, hwnd: HWND, w: u32, h: u32) -> Res<Self> {
            // SAFETY: D3D11/DXGI object creation on our device.
            unsafe {
                let vdev: ID3D11VideoDevice = device.cast()?;
                let vctx: ID3D11VideoContext = device.GetImmediateContext()?.cast()?;
                let rate = DXGI_RATIONAL { Numerator: 60, Denominator: 1 };
                let cd = D3D11_VIDEO_PROCESSOR_CONTENT_DESC {
                    InputFrameFormat: D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
                    InputFrameRate: rate,
                    InputWidth: w,
                    InputHeight: h,
                    OutputFrameRate: rate,
                    OutputWidth: w,
                    OutputHeight: h,
                    Usage: D3D11_VIDEO_USAGE_OPTIMAL_SPEED,
                };
                let en = vdev.CreateVideoProcessorEnumerator(&cd)?;
                let vp = vdev.CreateVideoProcessor(&en, 0)?;
                let src = RECT { left: 0, top: 0, right: w as i32, bottom: h as i32 };
                vctx.VideoProcessorSetStreamSourceRect(&vp, 0, true, Some(&src));
                vctx.VideoProcessorSetStreamDestRect(&vp, 0, true, Some(&src));
                vctx.VideoProcessorSetStreamAutoProcessingMode(&vp, 0, false);
                if let Ok(v1) = vctx.cast::<ID3D11VideoContext1>() {
                    v1.VideoProcessorSetStreamColorSpace1(&vp, 0, DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P709);
                    v1.VideoProcessorSetOutputColorSpace1(&vp, DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709);
                }
                let factory: IDXGIFactory2 = device.cast::<IDXGIDevice>()?.GetAdapter()?.GetParent()?;
                let desc = DXGI_SWAP_CHAIN_DESC1 {
                    Width: w,
                    Height: h,
                    Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                    SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                    BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
                    BufferCount: 2,
                    Scaling: DXGI_SCALING_STRETCH,
                    SwapEffect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
                    AlphaMode: DXGI_ALPHA_MODE_IGNORE,
                    ..Default::default()
                };
                let swap = factory.CreateSwapChainForHwnd(device, hwnd, &desc, None, None)?;
                Ok(Self { vdev, vctx, en, vp, swap, views: HashMap::new() })
            }
        }

        fn draw(&mut self, tex: &ID3D11Texture2D, slice: u32) -> Res<()> {
            // SAFETY: views on textures of the same device; one stream.
            unsafe {
                let key = (tex.as_raw() as usize, slice);
                if !self.views.contains_key(&key) {
                    let d = D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC {
                        FourCC: 0,
                        ViewDimension: D3D11_VPIV_DIMENSION_TEXTURE2D,
                        Anonymous: D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC_0 {
                            Texture2D: D3D11_TEX2D_VPIV { MipSlice: 0, ArraySlice: slice },
                        },
                    };
                    let mut v = None;
                    self.vdev.CreateVideoProcessorInputView(tex, &self.en, &d, Some(&mut v))?;
                    if self.views.len() > 64 {
                        self.views.clear();
                    }
                    self.views.insert(key, v.ok_or("no input view")?);
                }
                let input = self.views[&key].clone();
                let back: ID3D11Texture2D = self.swap.GetBuffer(0)?;
                let od = D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC {
                    ViewDimension: D3D11_VPOV_DIMENSION_TEXTURE2D,
                    Anonymous: D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC_0 { Texture2D: D3D11_TEX2D_VPOV { MipSlice: 0 } },
                };
                let mut ov = None;
                self.vdev.CreateVideoProcessorOutputView(&back, &self.en, &od, Some(&mut ov))?;
                let ov = ov.ok_or("no output view")?;
                let streams = [D3D11_VIDEO_PROCESSOR_STREAM {
                    Enable: true.into(),
                    pInputSurface: ManuallyDrop::new(Some(input)),
                    ..Default::default()
                }];
                let r = self.vctx.VideoProcessorBlt(&self.vp, &ov, 0, &streams);
                let [mut s] = streams;
                ManuallyDrop::drop(&mut s.pInputSurface);
                r?;
                self.swap.Present(0, DXGI_PRESENT(0)).ok()?;
                Ok(())
            }
        }
    }

    pub fn run() -> Res<()> {
        init_process();
        let args: Vec<String> = std::env::args().collect();
        let secs: u32 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(30);
        let max_height: u32 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1080);
        let stats = Arc::new(Stats::default());
        let (tx, rx) = mpsc::channel::<Produced>();
        start(SourceConfig { max_height, kbps: 8000, fps: 60 }, stats.clone(), move |p| {
            let _ = tx.send(p);
        });

        let hwnd = create_window()?;
        let mut device: Option<ID3D11Device> = None;
        // SAFETY: device creation with video support (needed for DXVA).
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
            )?;
        }
        let device = device.ok_or("no device")?;
        let mut decoder: Option<Decoder> = None;
        let mut renderer: Option<Renderer> = None;
        let mut waiting_key = true;

        let reporter = stats.clone();
        std::thread::spawn(move || {
            let cpu0 = cpu_time::ProcessTime::now();
            for sec in 1..=secs {
                std::thread::sleep(Duration::from_secs(1));
                println!("{}", reporter.report_line(sec));
            }
            println!("\nOPTION A (MF + D3D11) max-height {max_height}: {}", reporter.summary());
            println!("process CPU: {:.1} s over {secs} s", cpu0.elapsed().as_secs_f64());
            std::process::exit(0);
        });

        loop {
            // SAFETY: standard message pump.
            unsafe {
                let mut msg = MSG::default();
                while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                    if msg.message == WM_QUIT {
                        return Ok(());
                    }
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            let Ok(p) = rx.recv_timeout(Duration::from_millis(2)) else { continue };
            if waiting_key && !p.keyframe {
                continue;
            }
            waiting_key = false;
            if decoder.is_none() {
                decoder = Some(Decoder::new(&device, p.width, p.height)?);
                renderer = Some(Renderer::new(&device, hwnd, p.width, p.height)?);
            }
            let (Some(dec), Some(ren)) = (decoder.as_mut(), renderer.as_mut()) else { continue };
            match dec.decode(&p) {
                Ok(frames) => {
                    for (tex, slice, id) in frames {
                        ren.draw(&tex, slice)?;
                        stats.shown(id);
                    }
                }
                Err(e) => {
                    eprintln!("decode error: {e}");
                    waiting_key = true;
                    stats.force_keyframe.store(true, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
    }
}
