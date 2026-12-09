//! DXGI Desktop Duplication capturer.
//!
//! * The D3D11 device is created on the adapter that owns the output
//!   (duplication only works there; matters on hybrid-GPU laptops).
//! * Each new desktop image is copied on the GPU into a texture from a small
//!   pool; the duplicated surface is released immediately so the OS can keep
//!   composing. A [`Frame`] keeps its texture until dropped.
//! * `DXGI_ERROR_ACCESS_LOST` (mode change, full-screen switch, desktop
//!   switch) recreates the duplication transparently.
//!
//! The process must be Per-Monitor DPI Aware V2 for `DuplicateOutput1` and
//! for correct coordinates; call [`init_process`] once at startup.

use crate::cursor;
use crate::{CaptureError, Captured, Capturer, CursorPosition, DisplayInfo, Frame, Rect};
use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{E_ACCESSDENIED, HMODULE, RECT};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_UNKNOWN;
use windows::Win32::Graphics::Direct3D11::{
    D3D11_BIND_RENDER_TARGET, D3D11_BIND_SHADER_RESOURCE, D3D11_CPU_ACCESS_READ,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAP_READ, D3D11_MAPPED_SUBRESOURCE, D3D11_SDK_VERSION,
    D3D11_TEXTURE2D_DESC, D3D11_USAGE_DEFAULT, D3D11_USAGE_STAGING, D3D11CreateDevice,
    ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
};
use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_SAMPLE_DESC};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_NOT_FOUND, DXGI_ERROR_WAIT_TIMEOUT,
    DXGI_OUTDUPL_FRAME_INFO, DXGI_OUTDUPL_POINTER_SHAPE_INFO,
    DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR, DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR,
    DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME, IDXGIAdapter1, IDXGIFactory1, IDXGIOutput,
    IDXGIOutput1, IDXGIOutput5, IDXGIOutputDuplication, IDXGIResource,
};
use windows::Win32::Graphics::Gdi::{GetMonitorInfoW, HMONITOR, MONITORINFO};
use windows::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForMonitor, MDT_EFFECTIVE_DPI,
    SetProcessDpiAwarenessContext,
};
use windows::core::Interface;

const MONITORINFOF_PRIMARY: u32 = 1;

/// Time elapsed since a QueryPerformanceCounter timestamp (DXGI reports
/// `LastPresentTime` in QPC ticks).
fn qpc_age(ticks: i64) -> Option<Duration> {
    if ticks <= 0 {
        return None;
    }
    let (mut now, mut freq) = (0i64, 0i64);
    // SAFETY: out-pointers to locals.
    unsafe {
        QueryPerformanceCounter(&mut now).ok()?;
        QueryPerformanceFrequency(&mut freq).ok()?;
    }
    let delta = now.checked_sub(ticks)?;
    if freq <= 0 || delta < 0 {
        return None;
    }
    Some(Duration::from_secs_f64(delta as f64 / freq as f64))
}

fn platform(context: &str, e: windows::core::Error) -> CaptureError {
    CaptureError::Platform(format!("{context}: {e}"))
}

/// Makes the process Per-Monitor DPI Aware V2. Safe to call more than once
/// (a second call fails harmlessly if awareness is already set, e.g. by a
/// manifest).
pub fn init_process() {
    // SAFETY: plain Win32 call with a predefined constant.
    let _ = unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
}

/// One output (monitor) together with the adapter that drives it.
struct OutputRef {
    info: DisplayInfo,
    adapter: IDXGIAdapter1,
    output: IDXGIOutput,
}

/// The displays attached to the desktop, without duplicating any: safe to
/// call while a [`DxgiCapturer`] is capturing (creating a second capturer
/// for the same display would fail with `E_INVALIDARG`).
pub fn list_displays() -> Result<Vec<DisplayInfo>, CaptureError> {
    Ok(enumerate()?.into_iter().map(|o| o.info).collect())
}

fn enumerate() -> Result<Vec<OutputRef>, CaptureError> {
    // SAFETY: COM factory creation; the result is reference counted.
    let factory: IDXGIFactory1 =
        unsafe { CreateDXGIFactory1() }.map_err(|e| platform("CreateDXGIFactory1", e))?;
    let mut out = Vec::new();
    let mut id = 0u32;
    for a in 0.. {
        // SAFETY: enumeration stops at DXGI_ERROR_NOT_FOUND.
        let adapter = match unsafe { factory.EnumAdapters1(a) } {
            Ok(x) => x,
            Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
            Err(e) => return Err(platform("EnumAdapters1", e)),
        };
        for o in 0.. {
            // SAFETY: as above.
            let output = match unsafe { adapter.EnumOutputs(o) } {
                Ok(x) => x,
                Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
                Err(e) => return Err(platform("EnumOutputs", e)),
            };
            // SAFETY: GetDesc fills a plain struct.
            let desc = unsafe { output.GetDesc() }.map_err(|e| platform("GetDesc", e))?;
            if !desc.AttachedToDesktop.as_bool() {
                continue;
            }
            id += 1;
            let r = desc.DesktopCoordinates;
            let name_len = desc
                .DeviceName
                .iter()
                .position(|c| *c == 0)
                .unwrap_or(desc.DeviceName.len());
            out.push(OutputRef {
                info: DisplayInfo {
                    id,
                    name: String::from_utf16_lossy(&desc.DeviceName[..name_len]),
                    x: r.left,
                    y: r.top,
                    width: (r.right - r.left).unsigned_abs(),
                    height: (r.bottom - r.top).unsigned_abs(),
                    scale_percent: scale_percent(desc.Monitor),
                    primary: is_primary(desc.Monitor),
                },
                adapter: adapter.clone(),
                output,
            });
        }
    }
    Ok(out)
}

fn scale_percent(monitor: HMONITOR) -> u32 {
    let (mut x, mut y) = (0u32, 0u32);
    // SAFETY: out-pointers to locals.
    match unsafe { GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &mut x, &mut y) } {
        Ok(()) if x > 0 => (x * 100 + 48) / 96,
        _ => 100,
    }
}

fn is_primary(monitor: HMONITOR) -> bool {
    let mut mi = MONITORINFO {
        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: cbSize is set as the API requires; out-pointer to a local.
    unsafe { GetMonitorInfoW(monitor, &mut mi) }.as_bool() && mi.dwFlags & MONITORINFOF_PRIMARY != 0
}

/// Texture pool shared between the capturer and the frames it hands out.
type Pool = Rc<RefCell<Vec<ID3D11Texture2D>>>;

/// Windows-specific part of a [`Frame`]: a GPU texture that goes back to the
/// capturer's pool when the frame is dropped.
#[derive(Debug)]
pub(crate) struct FrameInner {
    texture: Option<ID3D11Texture2D>,
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    pool: Pool,
}

impl Drop for FrameInner {
    fn drop(&mut self) {
        if let Some(t) = self.texture.take() {
            let mut pool = self.pool.borrow_mut();
            if pool.len() < POOL_MAX {
                pool.push(t);
            }
        }
    }
}

const POOL_MAX: usize = 4;

impl Frame {
    /// The frame as a BGRA texture on the capturer's D3D11 device.
    pub fn d3d11_texture(&self) -> Option<&ID3D11Texture2D> {
        self.inner.texture.as_ref()
    }

    /// The device that owns [`Frame::d3d11_texture`]; the encoder must use it.
    pub fn d3d11_device(&self) -> &ID3D11Device {
        &self.inner.device
    }

    /// Copies the frame to system memory as tightly packed BGRA rows.
    /// Slow (GPU → CPU); for tools, tests and the software encoder only.
    pub fn read_bgra(&self) -> Result<Vec<u8>, CaptureError> {
        let tex = self
            .inner
            .texture
            .as_ref()
            .ok_or_else(|| CaptureError::Platform("frame has no texture".into()))?;
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        // SAFETY: GetDesc fills a plain struct.
        unsafe { tex.GetDesc(&mut desc) };
        desc.Usage = D3D11_USAGE_STAGING;
        desc.BindFlags = 0;
        desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
        desc.MiscFlags = 0;
        let mut staging: Option<ID3D11Texture2D> = None;
        // SAFETY: valid desc; out-pointer to a local Option.
        unsafe {
            self.inner
                .device
                .CreateTexture2D(&desc, None, Some(&mut staging))
        }
        .map_err(|e| platform("CreateTexture2D(staging)", e))?;
        let staging = staging.ok_or_else(|| CaptureError::Platform("no staging texture".into()))?;
        let ctx = &self.inner.context;
        // SAFETY: both textures belong to the same device and have equal size/format.
        unsafe { ctx.CopyResource(&staging, tex) };
        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        // SAFETY: staging texture with CPU read access; unmapped below.
        unsafe { ctx.Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped)) }
            .map_err(|e| platform("Map", e))?;
        let row = self.width as usize * 4;
        let pitch = mapped.RowPitch as usize;
        let mut out = Vec::with_capacity(row * self.height as usize);
        for y in 0..self.height as usize {
            // SAFETY: the mapping covers `height` rows of `RowPitch` bytes, and
            // RowPitch >= width * 4 for a BGRA texture.
            let src = unsafe {
                std::slice::from_raw_parts((mapped.pData as *const u8).add(y * pitch), row)
            };
            out.extend_from_slice(src);
        }
        // SAFETY: matches the Map above.
        unsafe { ctx.Unmap(&staging, 0) };
        Ok(out)
    }
}

/// Desktop Duplication capturer for one display.
///
/// Windows allows only one duplication of a given display per process at a
/// time: creating a second `DxgiCapturer` for the same display while the
/// first is alive fails (`E_INVALIDARG`). Keep one per display and share it.
pub struct DxgiCapturer {
    info: DisplayInfo,
    output: IDXGIOutput,
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    dupl: Option<IDXGIOutputDuplication>,
    pool: Pool,
    shape_buf: Vec<u8>,
    meta_buf: Vec<u8>,
}

impl DxgiCapturer {
    pub fn new(display_id: Option<u32>) -> Result<Self, CaptureError> {
        let outputs = enumerate()?;
        let chosen = match display_id {
            Some(id) => outputs
                .into_iter()
                .find(|o| o.info.id == id)
                .ok_or(CaptureError::NoSuchDisplay(id))?,
            None => {
                let mut outputs = outputs;
                let idx = outputs.iter().position(|o| o.info.primary).unwrap_or(0);
                if outputs.is_empty() {
                    return Err(CaptureError::Platform(
                        "no display attached to the desktop".into(),
                    ));
                }
                outputs.swap_remove(idx)
            }
        };

        let mut device: Option<ID3D11Device> = None;
        let mut context: Option<ID3D11DeviceContext> = None;
        // SAFETY: device creation on the output's own adapter; out-pointers to locals.
        unsafe {
            D3D11CreateDevice(
                &chosen.adapter,
                D3D_DRIVER_TYPE_UNKNOWN,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
        }
        .map_err(|e| platform("D3D11CreateDevice", e))?;
        let device = device.ok_or_else(|| CaptureError::Platform("no D3D11 device".into()))?;
        let context = context.ok_or_else(|| CaptureError::Platform("no D3D11 context".into()))?;

        let mut c = Self {
            info: chosen.info,
            output: chosen.output,
            device,
            context,
            dupl: None,
            pool: Rc::new(RefCell::new(Vec::new())),
            shape_buf: Vec::new(),
            meta_buf: Vec::new(),
        };
        c.ensure_duplication()?;
        Ok(c)
    }

    /// The D3D11 device frames are produced on (share it with the encoder).
    pub fn device(&self) -> &ID3D11Device {
        &self.device
    }

    fn ensure_duplication(&mut self) -> Result<&IDXGIOutputDuplication, CaptureError> {
        if self.dupl.is_none() {
            self.dupl = Some(self.duplicate()?);
            // A rebuild usually follows a mode change: re-read the output so
            // `display()` reports the current resolution, position and scale.
            self.refresh_info();
        }
        self.dupl
            .as_ref()
            .ok_or_else(|| CaptureError::Platform("duplication missing".into()))
    }

    fn refresh_info(&mut self) {
        // SAFETY: GetDesc fills a plain struct; on failure keep the old info.
        let Ok(desc) = (unsafe { self.output.GetDesc() }) else {
            return;
        };
        let r = desc.DesktopCoordinates;
        self.info.x = r.left;
        self.info.y = r.top;
        self.info.width = (r.right - r.left).unsigned_abs();
        self.info.height = (r.bottom - r.top).unsigned_abs();
        self.info.scale_percent = scale_percent(desc.Monitor);
        self.info.primary = is_primary(desc.Monitor);
    }

    fn duplicate(&self) -> Result<IDXGIOutputDuplication, CaptureError> {
        let map_err = |e: windows::core::Error| {
            if e.code() == E_ACCESSDENIED {
                CaptureError::DesktopUnavailable
            } else {
                platform("DuplicateOutput", e)
            }
        };
        // Prefer DuplicateOutput1 (asks for BGRA explicitly, works with HDR
        // and needs DPI awareness); fall back to the Windows 8 API.
        if let Ok(o5) = self.output.cast::<IDXGIOutput5>() {
            // SAFETY: device belongs to the output's adapter.
            match unsafe { o5.DuplicateOutput1(&self.device, 0, &[DXGI_FORMAT_B8G8R8A8_UNORM]) } {
                Ok(d) => return Ok(d),
                Err(e) if e.code() == E_ACCESSDENIED => {
                    return Err(CaptureError::DesktopUnavailable);
                }
                Err(_) => {}
            }
        }
        let o1: IDXGIOutput1 = self
            .output
            .cast()
            .map_err(|e| platform("IDXGIOutput1", e))?;
        // SAFETY: as above.
        unsafe { o1.DuplicateOutput(&self.device) }.map_err(map_err)
    }

    fn take_texture(&self, like: &D3D11_TEXTURE2D_DESC) -> Result<ID3D11Texture2D, CaptureError> {
        while let Some(t) = self.pool.borrow_mut().pop() {
            let mut d = D3D11_TEXTURE2D_DESC::default();
            // SAFETY: GetDesc fills a plain struct.
            unsafe { t.GetDesc(&mut d) };
            if d.Width == like.Width && d.Height == like.Height && d.Format == like.Format {
                return Ok(t);
            }
        }
        let desc = D3D11_TEXTURE2D_DESC {
            Width: like.Width,
            Height: like.Height,
            MipLevels: 1,
            ArraySize: 1,
            Format: like.Format,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_DEFAULT,
            // RENDER_TARGET is required for D3D11 Video Processor input views
            // (BGRA -> NV12 conversion in the encoder).
            BindFlags: (D3D11_BIND_SHADER_RESOURCE.0 | D3D11_BIND_RENDER_TARGET.0) as u32,
            CPUAccessFlags: 0,
            MiscFlags: 0,
        };
        let mut t: Option<ID3D11Texture2D> = None;
        // SAFETY: valid desc; out-pointer to a local Option.
        unsafe { self.device.CreateTexture2D(&desc, None, Some(&mut t)) }
            .map_err(|e| platform("CreateTexture2D", e))?;
        t.ok_or_else(|| CaptureError::Platform("no texture".into()))
    }

    fn read_dirty_rects(&mut self, dupl: &IDXGIOutputDuplication, meta_size: u32) -> Vec<Rect> {
        if meta_size == 0 {
            return Vec::new();
        }
        self.meta_buf.resize(meta_size as usize, 0);
        let mut needed = 0u32;
        // SAFETY: buffer of `meta_size` bytes; RECT has no invalid bit patterns.
        let ok = unsafe {
            dupl.GetFrameDirtyRects(
                meta_size,
                self.meta_buf.as_mut_ptr().cast::<RECT>(),
                &mut needed,
            )
        };
        if ok.is_err() {
            return Vec::new();
        }
        let n = needed as usize / std::mem::size_of::<RECT>();
        // SAFETY: the API wrote `needed` bytes of RECTs into the buffer; read
        // unaligned because a Vec<u8> carries no alignment guarantee.
        (0..n)
            .map(|i| unsafe {
                std::ptr::read_unaligned(self.meta_buf.as_ptr().cast::<RECT>().add(i))
            })
            .map(|r| Rect {
                x: r.left,
                y: r.top,
                width: (r.right - r.left).max(0) as u32,
                height: (r.bottom - r.top).max(0) as u32,
            })
            .collect()
    }

    fn read_pointer_shape(
        &mut self,
        dupl: &IDXGIOutputDuplication,
        size: u32,
    ) -> Option<cursor::CursorShape> {
        self.shape_buf.resize(size as usize, 0);
        let mut needed = 0u32;
        let mut info = DXGI_OUTDUPL_POINTER_SHAPE_INFO::default();
        // SAFETY: buffer of `size` bytes and out-pointers to locals.
        unsafe {
            dupl.GetFramePointerShape(
                size,
                self.shape_buf.as_mut_ptr().cast(),
                &mut needed,
                &mut info,
            )
        }
        .ok()?;
        let data = &self.shape_buf[..needed as usize];
        let hs = (info.HotSpot.x.max(0) as u32, info.HotSpot.y.max(0) as u32);
        let pitch = info.Pitch as usize;
        match info.Type as i32 {
            t if t == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR.0 => {
                cursor::from_color_bgra(info.Width, info.Height, pitch, data, hs)
            }
            t if t == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR.0 => {
                cursor::from_masked_color_bgra(info.Width, info.Height, pitch, data, hs)
            }
            t if t == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME.0 => {
                cursor::from_monochrome(info.Width, info.Height, pitch, data, hs)
            }
            _ => None,
        }
    }
}

impl Capturer for DxgiCapturer {
    fn displays(&self) -> Result<Vec<DisplayInfo>, CaptureError> {
        Ok(enumerate()?.into_iter().map(|o| o.info).collect())
    }

    fn display(&self) -> &DisplayInfo {
        &self.info
    }

    fn capture(&mut self, timeout: Duration) -> Result<Captured, CaptureError> {
        let dupl = self.ensure_duplication()?.clone();
        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource: Option<IDXGIResource> = None;
        let ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
        // SAFETY: out-pointers to locals; every successful acquire is paired
        // with ReleaseFrame below.
        match unsafe { dupl.AcquireNextFrame(ms, &mut info, &mut resource) } {
            Ok(()) => {}
            Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => return Ok(Captured::default()),
            Err(e) if e.code() == DXGI_ERROR_ACCESS_LOST => {
                // Mode change or desktop switch: rebuild on the next call.
                self.dupl = None;
                return Ok(Captured::default());
            }
            Err(e) => {
                self.dupl = None;
                return Err(platform("AcquireNextFrame", e));
            }
        }

        let result = self.process_frame(&dupl, &info, resource);
        // SAFETY: pairs with the successful AcquireNextFrame above.
        let released = unsafe { dupl.ReleaseFrame() };
        if let Err(e) = released
            && e.code() == DXGI_ERROR_ACCESS_LOST
        {
            self.dupl = None;
        }
        result
    }
}

impl DxgiCapturer {
    fn process_frame(
        &mut self,
        dupl: &IDXGIOutputDuplication,
        info: &DXGI_OUTDUPL_FRAME_INFO,
        resource: Option<IDXGIResource>,
    ) -> Result<Captured, CaptureError> {
        let mut out = Captured::default();
        let acquired_at = Instant::now();
        let present_age = qpc_age(info.LastPresentTime);

        if info.LastMouseUpdateTime != 0 {
            let p = info.PointerPosition;
            out.cursor_position = Some(CursorPosition {
                x: p.Position.x,
                y: p.Position.y,
                visible: p.Visible.as_bool(),
            });
        }
        if info.PointerShapeBufferSize > 0 {
            out.cursor_shape = self.read_pointer_shape(dupl, info.PointerShapeBufferSize);
        }

        // LastPresentTime == 0 means only the cursor changed.
        if info.LastPresentTime != 0
            && let Some(resource) = resource
        {
            let src: ID3D11Texture2D = resource
                .cast()
                .map_err(|e| platform("desktop texture", e))?;
            let mut desc = D3D11_TEXTURE2D_DESC::default();
            // SAFETY: GetDesc fills a plain struct.
            unsafe { src.GetDesc(&mut desc) };
            let dirty = self.read_dirty_rects(dupl, info.TotalMetadataBufferSize);
            let dst = self.take_texture(&desc)?;
            // SAFETY: same device, same size and format (checked in take_texture).
            unsafe { self.context.CopyResource(&dst, &src) };
            out.frame = Some(Frame {
                display_id: self.info.id,
                width: desc.Width,
                height: desc.Height,
                dirty,
                accumulated: info.AccumulatedFrames,
                acquired_at,
                present_age,
                inner: FrameInner {
                    texture: Some(dst),
                    device: self.device.clone(),
                    context: self.context.clone(),
                    pool: self.pool.clone(),
                },
            });
        }
        Ok(out)
    }
}
