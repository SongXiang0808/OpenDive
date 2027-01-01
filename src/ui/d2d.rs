//! Native Windows Direct2D (`d2d1.dll`) + DirectWrite (`dwrite.dll`) premultiplied-ARGB renderer.
//!
//! Loaded dynamically via `libloading` so zero extra crates or MSVC `.lib` files are needed on
//! `x86_64-pc-windows-gnu`. Uses `ID2D1DCRenderTarget` bound to a persistent 32-bit top-down
//! `CreateDIBSection` so we get:
//! - True Direct2D sub-pixel vector anti-aliasing (rounded rects, cubic Bezier curves, gradients,
//!   smooth Catmull-Rom ink strokes with round caps/joins, exact official Skydive Blossom & Cursor)
//! - True DirectWrite grayscale anti-aliased typography (`Segoe UI Variable` / `Segoe UI` + automatic
//!   Windows CJK/emoji font fallback, exact `DWRITE_TEXT_METRICS`, wrapping & ellipsis trimming)
//! - Zero-copy `UpdateLayeredWindow` presentation on high-DPI & 4K layered Win32 windows.

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use crate::platform::win32;
use libloading::Library;
use std::ffi::c_void;
use std::ptr;

type HRESULT = i32;

#[repr(C)]
#[derive(Clone, Copy)]
struct GUID {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const IID_ID2D1_FACTORY: GUID = GUID {
    data1: 0x0615_2247,
    data2: 0x6f50,
    data3: 0x465a,
    data4: [0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07],
};

const IID_IDWRITE_FACTORY: GUID = GUID {
    data1: 0xb859_ee5a,
    data2: 0xd838,
    data3: 0x4b5b,
    data4: [0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48],
};

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Point2F {
    pub x: f32,
    pub y: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RectF {
    pub left: f32,
    pub top: f32,
    pub right: f32,
    pub bottom: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RoundedRect {
    pub rect: RectF,
    pub radius_x: f32,
    pub radius_y: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Ellipse {
    pub point: Point2F,
    pub radius_x: f32,
    pub radius_y: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ColorF {
    pub r: f32,
    pub g: f32,
    pub b: f32,
    pub a: f32,
}

impl ColorF {
    #[inline]
    pub fn rgba(r: u8, g: u8, b: u8, a: f32) -> Self {
        Self {
            r: r as f32 / 255.0,
            g: g as f32 / 255.0,
            b: b as f32 / 255.0,
            a: a.clamp(0.0, 1.0),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Matrix3x2F {
    pub m11: f32,
    pub m12: f32,
    pub m21: f32,
    pub m22: f32,
    pub dx: f32,
    pub dy: f32,
}

impl Matrix3x2F {
    pub const IDENTITY: Self = Self {
        m11: 1.0,
        m12: 0.0,
        m21: 0.0,
        m22: 1.0,
        dx: 0.0,
        dy: 0.0,
    };

    pub fn translate_scale_rotate(
        tx: f32,
        ty: f32,
        sx: f32,
        sy: f32,
        angle_rad: f32,
        pivot_x: f32,
        pivot_y: f32,
    ) -> Self {
        let (s, c) = angle_rad.sin_cos();
        // M = T(-pivot) * R(angle) * S(sx, sy) * T(tx, ty)
        let m11 = c * sx;
        let m12 = s * sy;
        let m21 = -s * sx;
        let m22 = c * sy;
        let dx = tx - (pivot_x * m11 + pivot_y * m21);
        let dy = ty - (pivot_x * m12 + pivot_y * m22);
        Self {
            m11,
            m12,
            m21,
            m22,
            dx,
            dy,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2D1_PIXEL_FORMAT {
    format: u32,
    alpha_mode: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2D1_RENDER_TARGET_PROPERTIES {
    rt_type: u32,
    pixel_format: D2D1_PIXEL_FORMAT,
    dpi_x: f32,
    dpi_y: f32,
    usage: u32,
    min_level: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2D1_BRUSH_PROPERTIES {
    opacity: f32,
    transform: Matrix3x2F,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GradientStop {
    pub position: f32,
    pub color: ColorF,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES {
    start_point: Point2F,
    end_point: Point2F,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES {
    center: Point2F,
    origin_offset: Point2F,
    radius_x: f32,
    radius_y: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2D1_STROKE_STYLE_PROPERTIES {
    start_cap: u32,
    end_cap: u32,
    dash_cap: u32,
    line_join: u32,
    miter_limit: f32,
    dash_style: u32,
    dash_offset: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BezierSegment {
    pub point1: Point2F,
    pub point2: Point2F,
    pub point3: Point2F,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2D1_ARC_SEGMENT {
    point: Point2F,
    size: Point2F,
    rotation_angle: f32,
    sweep_direction: u32,
    arc_size: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct DWriteTextMetrics {
    pub left: f32,
    pub top: f32,
    pub width: f32,
    pub width_including_trailing_whitespace: f32,
    pub height: f32,
    pub layout_width: f32,
    pub layout_height: f32,
    pub max_bidi_reordering_depth: u32,
    pub line_count: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DWriteTrimming {
    granularity: u32,
    delimiter: u32,
    delimiter_count: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TextAlign {
    Leading,
    Trailing,
    Center,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ParagraphAlign {
    Near,
    Far,
    Center,
}

type FnD2D1CreateFactory = unsafe extern "system" fn(
    factory_type: u32,
    riid: *const GUID,
    options: *const c_void,
    out_factory: *mut *mut c_void,
) -> HRESULT;

type FnDWriteCreateFactory = unsafe extern "system" fn(
    factory_type: u32,
    iid: *const GUID,
    out_factory: *mut *mut c_void,
) -> HRESULT;

#[inline]
unsafe fn vtbl_slot(obj: *mut c_void, idx: usize) -> *const c_void {
    let vtbl = *(obj as *const *const *const c_void);
    *vtbl.add(idx)
}

#[inline]
unsafe fn com_release(obj: *mut c_void) {
    if !obj.is_null() {
        let f: unsafe extern "system" fn(*mut c_void) -> u32 =
            std::mem::transmute(vtbl_slot(obj, 2));
        f(obj);
    }
}

/// Reusable Direct2D + DirectWrite surface backed by a 32-bit premultiplied BGRA DIB section.
pub struct D2dSurface {
    _d2d_lib: Library,
    _dwrite_lib: Library,
    d2d_factory: *mut c_void,
    dwrite_factory: *mut c_void,
    rt: *mut c_void,
    round_stroke: *mut c_void,
    solid_brush: *mut c_void,
    hdc_mem: win32::HDC,
    hbm: win32::HBITMAP,
    old_bm: win32::HGDIOBJ,
    bits: *mut u32,
    width: i32,
    height: i32,
    primary_font: String,
    blossom_geom: *mut c_void,
    cursor_geom: *mut c_void,
}

impl Drop for D2dSurface {
    fn drop(&mut self) {
        unsafe {
            com_release(self.blossom_geom);
            com_release(self.cursor_geom);
            com_release(self.solid_brush);
            com_release(self.round_stroke);
            com_release(self.rt);
            com_release(self.dwrite_factory);
            com_release(self.d2d_factory);
            if !self.hdc_mem.is_null() {
                if !self.old_bm.is_null() {
                    win32::SelectObject(self.hdc_mem, self.old_bm);
                }
                if !self.hbm.is_null() {
                    win32::DeleteObject(self.hbm);
                }
                win32::DeleteDC(self.hdc_mem);
            }
        }
    }
}

impl D2dSurface {
    pub fn new(width: i32, height: i32) -> Result<Self, String> {
        let w = width.max(1);
        let h = height.max(1);
        unsafe {
            let d2d_lib =
                Library::new("d2d1.dll").map_err(|e| format!("Failed loading d2d1.dll: {}", e))?;
            let dwrite_lib = Library::new("dwrite.dll")
                .map_err(|e| format!("Failed loading dwrite.dll: {}", e))?;

            let create_d2d: FnD2D1CreateFactory = *d2d_lib
                .get(b"D2D1CreateFactory\0")
                .map_err(|e| format!("Missing D2D1CreateFactory: {}", e))?;
            let create_dw: FnDWriteCreateFactory = *dwrite_lib
                .get(b"DWriteCreateFactory\0")
                .map_err(|e| format!("Missing DWriteCreateFactory: {}", e))?;

            let mut d2d_factory: *mut c_void = ptr::null_mut();
            let hr = create_d2d(0, &IID_ID2D1_FACTORY, ptr::null(), &mut d2d_factory);
            if hr < 0 || d2d_factory.is_null() {
                return Err(format!("D2D1CreateFactory failed: 0x{:08x}", hr as u32));
            }

            let mut dwrite_factory: *mut c_void = ptr::null_mut();
            let hr = create_dw(0, &IID_IDWRITE_FACTORY, &mut dwrite_factory);
            if hr < 0 || dwrite_factory.is_null() {
                com_release(d2d_factory);
                return Err(format!("DWriteCreateFactory failed: 0x{:08x}", hr as u32));
            }

            let rt_props = D2D1_RENDER_TARGET_PROPERTIES {
                rt_type: 0, // D2D1_RENDER_TARGET_TYPE_DEFAULT
                pixel_format: D2D1_PIXEL_FORMAT {
                    format: 87,    // DXGI_FORMAT_B8G8R8A8_UNORM
                    alpha_mode: 1, // D2D1_ALPHA_MODE_PREMULTIPLIED
                },
                dpi_x: 96.0,
                dpi_y: 96.0,
                usage: 0,
                min_level: 0,
            };
            let mut rt: *mut c_void = ptr::null_mut();
            let f_create_dc: unsafe extern "system" fn(
                *mut c_void,
                *const D2D1_RENDER_TARGET_PROPERTIES,
                *mut *mut c_void,
            ) -> HRESULT = std::mem::transmute(vtbl_slot(d2d_factory, 16));
            let hr = f_create_dc(d2d_factory, &rt_props, &mut rt);
            if hr < 0 || rt.is_null() {
                com_release(dwrite_factory);
                com_release(d2d_factory);
                return Err(format!("CreateDCRenderTarget failed: 0x{:08x}", hr as u32));
            }

            let stroke_props = D2D1_STROKE_STYLE_PROPERTIES {
                start_cap: 2, // D2D1_CAP_STYLE_ROUND
                end_cap: 2,
                dash_cap: 2,
                line_join: 2, // D2D1_LINE_JOIN_ROUND
                miter_limit: 4.0,
                dash_style: 0,
                dash_offset: 0.0,
            };
            let mut round_stroke: *mut c_void = ptr::null_mut();
            let f_stroke: unsafe extern "system" fn(
                *mut c_void,
                *const D2D1_STROKE_STYLE_PROPERTIES,
                *const f32,
                u32,
                *mut *mut c_void,
            ) -> HRESULT = std::mem::transmute(vtbl_slot(d2d_factory, 11));
            let _ = f_stroke(d2d_factory, &stroke_props, ptr::null(), 0, &mut round_stroke);

            let white = ColorF::rgba(255, 255, 255, 1.0);
            let mut solid_brush: *mut c_void = ptr::null_mut();
            let f_brush: unsafe extern "system" fn(
                *mut c_void,
                *const ColorF,
                *const D2D1_BRUSH_PROPERTIES,
                *mut *mut c_void,
            ) -> HRESULT = std::mem::transmute(vtbl_slot(rt, 8));
            let hr = f_brush(rt, &white, ptr::null(), &mut solid_brush);
            if hr < 0 || solid_brush.is_null() {
                com_release(round_stroke);
                com_release(rt);
                com_release(dwrite_factory);
                com_release(d2d_factory);
                return Err(format!("CreateSolidColorBrush failed: 0x{:08x}", hr as u32));
            }

            let primary_font = pick_native_ui_font();

            let mut surf = Self {
                _d2d_lib: d2d_lib,
                _dwrite_lib: dwrite_lib,
                d2d_factory,
                dwrite_factory,
                rt,
                round_stroke,
                solid_brush,
                hdc_mem: ptr::null_mut(),
                hbm: ptr::null_mut(),
                old_bm: ptr::null_mut(),
                bits: ptr::null_mut(),
                width: 0,
                height: 0,
                primary_font,
                blossom_geom: ptr::null_mut(),
                cursor_geom: ptr::null_mut(),
            };
            surf.blossom_geom = surf.build_official_blossom_geometry();
            surf.cursor_geom = surf.build_official_cursor_geometry();
            surf.resize(w, h)?;
            Ok(surf)
        }
    }

    pub fn width(&self) -> i32 {
        self.width
    }

    pub fn height(&self) -> i32 {
        self.height
    }

    pub fn hdc(&self) -> win32::HDC {
        self.hdc_mem
    }

    pub fn pixels(&self) -> &[u32] {
        if self.bits.is_null() || self.width <= 0 || self.height <= 0 {
            &[]
        } else {
            unsafe {
                std::slice::from_raw_parts(self.bits, (self.width as usize) * (self.height as usize))
            }
        }
    }

    pub fn pixels_mut(&mut self) -> &mut [u32] {
        if self.bits.is_null() || self.width <= 0 || self.height <= 0 {
            &mut []
        } else {
            unsafe {
                std::slice::from_raw_parts_mut(
                    self.bits,
                    (self.width as usize) * (self.height as usize),
                )
            }
        }
    }

    pub fn resize(&mut self, width: i32, height: i32) -> Result<(), String> {
        let w = width.max(1);
        let h = height.max(1);
        if self.width == w && self.height == h && !self.hbm.is_null() {
            return Ok(());
        }
        unsafe {
            if !self.hdc_mem.is_null() {
                if !self.old_bm.is_null() {
                    win32::SelectObject(self.hdc_mem, self.old_bm);
                    self.old_bm = ptr::null_mut();
                }
                if !self.hbm.is_null() {
                    win32::DeleteObject(self.hbm);
                    self.hbm = ptr::null_mut();
                }
                win32::DeleteDC(self.hdc_mem);
                self.hdc_mem = ptr::null_mut();
            }

            let hdc_screen = win32::GetDC(ptr::null_mut());
            let hdc_mem = win32::CreateCompatibleDC(hdc_screen);
            let mut bmi = win32::BITMAPINFO::default();
            bmi.bmiHeader.biSize = std::mem::size_of::<win32::BITMAPINFOHEADER>() as u32;
            bmi.bmiHeader.biWidth = w;
            bmi.bmiHeader.biHeight = -h;
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = win32::BI_RGB;

            let mut bits: *mut c_void = ptr::null_mut();
            let hbm = win32::CreateDIBSection(
                hdc_mem,
                &bmi,
                win32::DIB_RGB_COLORS,
                &mut bits,
                ptr::null_mut(),
                0,
            );
            win32::ReleaseDC(ptr::null_mut(), hdc_screen);
            if hbm.is_null() || bits.is_null() {
                win32::DeleteDC(hdc_mem);
                return Err("CreateDIBSection failed for D2dSurface".to_string());
            }
            let old_bm = win32::SelectObject(hdc_mem, hbm);
            ptr::write_bytes(bits as *mut u8, 0, (w as usize) * (h as usize) * 4);

            self.hdc_mem = hdc_mem;
            self.hbm = hbm;
            self.old_bm = old_bm;
            self.bits = bits as *mut u32;
            self.width = w;
            self.height = h;
            Ok(())
        }
    }

    pub fn begin_draw(&mut self) -> Result<(), String> {
        unsafe {
            let sub = win32::RECT {
                left: 0,
                top: 0,
                right: self.width,
                bottom: self.height,
            };
            let f_bind: unsafe extern "system" fn(
                *mut c_void,
                win32::HDC,
                *const win32::RECT,
            ) -> HRESULT = std::mem::transmute(vtbl_slot(self.rt, 57));
            let hr = f_bind(self.rt, self.hdc_mem, &sub);
            if hr < 0 {
                return Err(format!("BindDC failed: 0x{:08x}", hr as u32));
            }
            let f_begin: unsafe extern "system" fn(*mut c_void) =
                std::mem::transmute(vtbl_slot(self.rt, 48));
            f_begin(self.rt);

            let f_dpi: unsafe extern "system" fn(*mut c_void, f32, f32) =
                std::mem::transmute(vtbl_slot(self.rt, 51));
            f_dpi(self.rt, 96.0, 96.0);

            let f_aa: unsafe extern "system" fn(*mut c_void, u32) =
                std::mem::transmute(vtbl_slot(self.rt, 32));
            f_aa(self.rt, 0); // D2D1_ANTIALIAS_MODE_PER_PRIMITIVE

            let f_taa: unsafe extern "system" fn(*mut c_void, u32) =
                std::mem::transmute(vtbl_slot(self.rt, 34));
            f_taa(self.rt, 2); // D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE (alpha-safe!)

            self.set_transform(&Matrix3x2F::IDENTITY);
            let clear = ColorF {
                r: 0.0,
                g: 0.0,
                b: 0.0,
                a: 0.0,
            };
            let f_clear: unsafe extern "system" fn(*mut c_void, *const ColorF) =
                std::mem::transmute(vtbl_slot(self.rt, 47));
            f_clear(self.rt, &clear);
            Ok(())
        }
    }

    pub fn end_draw(&mut self) -> Result<(), String> {
        unsafe {
            let mut t1 = 0u64;
            let mut t2 = 0u64;
            let f_end: unsafe extern "system" fn(*mut c_void, *mut u64, *mut u64) -> HRESULT =
                std::mem::transmute(vtbl_slot(self.rt, 49));
            let hr = f_end(self.rt, &mut t1, &mut t2);
            if hr < 0 {
                return Err(format!("EndDraw failed: 0x{:08x}", hr as u32));
            }
            Ok(())
        }
    }

    /// Presents the premultiplied BGRA DIB directly to a layered Win32 HWND with zero extra copy.
    pub fn present_to_layered(&self, hwnd: win32::HWND, win_x: i32, win_y: i32) {
        if hwnd.is_null() || self.hdc_mem.is_null() || self.width <= 0 || self.height <= 0 {
            return;
        }
        unsafe {
            let hdc_screen = win32::GetDC(ptr::null_mut());
            let pt_dst = win32::POINT { x: win_x, y: win_y };
            let sz = win32::SIZE {
                cx: self.width,
                cy: self.height,
            };
            let pt_src = win32::POINT { x: 0, y: 0 };
            let blend = win32::BLENDFUNCTION {
                BlendOp: win32::AC_SRC_OVER,
                BlendFlags: 0,
                SourceConstantAlpha: 255,
                AlphaFormat: win32::AC_SRC_ALPHA,
            };
            win32::UpdateLayeredWindow(
                hwnd,
                hdc_screen,
                &pt_dst,
                &sz,
                self.hdc_mem,
                &pt_src,
                0,
                &blend,
                win32::ULW_ALPHA,
            );
            win32::ReleaseDC(ptr::null_mut(), hdc_screen);
        }
    }

    #[inline]
    fn set_solid(&self, col: ColorF) {
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *const ColorF) =
                std::mem::transmute(vtbl_slot(self.solid_brush, 8));
            f(self.solid_brush, &col);
        }
    }

    pub fn set_transform(&self, m: &Matrix3x2F) {
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *const Matrix3x2F) =
                std::mem::transmute(vtbl_slot(self.rt, 30));
            f(self.rt, m);
        }
    }

    pub fn push_clip(&self, rect: RectF) {
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *const RectF, u32) =
                std::mem::transmute(vtbl_slot(self.rt, 45));
            f(self.rt, &rect, 0);
        }
    }

    pub fn pop_clip(&self) {
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void) =
                std::mem::transmute(vtbl_slot(self.rt, 46));
            f(self.rt);
        }
    }

    pub fn fill_rounded_rect(&self, x: f32, y: f32, w: f32, h: f32, r: f32, col: ColorF) {
        if col.a <= 0.001 || w <= 0.0 || h <= 0.0 {
            return;
        }
        let rr = RoundedRect {
            rect: RectF {
                left: x,
                top: y,
                right: x + w,
                bottom: y + h,
            },
            radius_x: r,
            radius_y: r,
        };
        self.set_solid(col);
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *const RoundedRect, *mut c_void) =
                std::mem::transmute(vtbl_slot(self.rt, 19));
            f(self.rt, &rr, self.solid_brush);
        }
    }

    pub fn draw_rounded_rect(
        &self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        r: f32,
        col: ColorF,
        stroke_w: f32,
    ) {
        if col.a <= 0.001 || stroke_w <= 0.01 || w <= 0.0 || h <= 0.0 {
            return;
        }
        let rr = RoundedRect {
            rect: RectF {
                left: x,
                top: y,
                right: x + w,
                bottom: y + h,
            },
            radius_x: r,
            radius_y: r,
        };
        self.set_solid(col);
        unsafe {
            let f: unsafe extern "system" fn(
                *mut c_void,
                *const RoundedRect,
                *mut c_void,
                f32,
                *mut c_void,
            ) = std::mem::transmute(vtbl_slot(self.rt, 18));
            f(self.rt, &rr, self.solid_brush, stroke_w, self.round_stroke);
        }
    }

    /// Multi-layered soft elevation shadow approximating Windows 11 `ThemeShadow`.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_soft_shadow_rounded_rect(
        &self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        r: f32,
        dy: f32,
        spread: f32,
        rgb: (u8, u8, u8),
        alpha: f32,
    ) {
        if alpha <= 0.002 || spread <= 0.5 {
            return;
        }
        const STEPS: usize = 7;
        for i in 0..STEPS {
            let t = (i + 1) as f32 / STEPS as f32; // 0.14 .. 1.0
            let expand = spread * t;
            let falloff = (1.0 - t * 0.85).powf(2.1);
            let layer_a = (alpha / (STEPS as f32 * 0.52)) * falloff;
            self.fill_rounded_rect(
                x - expand * 0.65,
                y + dy * (0.45 + 0.55 * t) - expand * 0.35,
                w + expand * 1.3,
                h + expand * 1.15,
                r + expand * 0.6,
                ColorF::rgba(rgb.0, rgb.1, rgb.2, layer_a),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn fill_rounded_rect_linear_gradient(
        &self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        r: f32,
        start: Point2F,
        end: Point2F,
        stops: &[GradientStop],
    ) {
        if stops.is_empty() || w <= 0.0 || h <= 0.0 {
            return;
        }
        unsafe {
            let Some(brush) = self.create_linear_brush(start, end, stops) else {
                return;
            };
            let rr = RoundedRect {
                rect: RectF {
                    left: x,
                    top: y,
                    right: x + w,
                    bottom: y + h,
                },
                radius_x: r,
                radius_y: r,
            };
            let f: unsafe extern "system" fn(*mut c_void, *const RoundedRect, *mut c_void) =
                std::mem::transmute(vtbl_slot(self.rt, 19));
            f(self.rt, &rr, brush);
            com_release(brush);
        }
    }

    pub fn fill_circle(&self, cx: f32, cy: f32, r: f32, col: ColorF) {
        if col.a <= 0.001 || r <= 0.0 {
            return;
        }
        let el = Ellipse {
            point: Point2F { x: cx, y: cy },
            radius_x: r,
            radius_y: r,
        };
        self.set_solid(col);
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *const Ellipse, *mut c_void) =
                std::mem::transmute(vtbl_slot(self.rt, 21));
            f(self.rt, &el, self.solid_brush);
        }
    }

    pub fn draw_circle(&self, cx: f32, cy: f32, r: f32, col: ColorF, stroke_w: f32) {
        if col.a <= 0.001 || r <= 0.0 || stroke_w <= 0.01 {
            return;
        }
        let el = Ellipse {
            point: Point2F { x: cx, y: cy },
            radius_x: r,
            radius_y: r,
        };
        self.set_solid(col);
        unsafe {
            let f: unsafe extern "system" fn(
                *mut c_void,
                *const Ellipse,
                *mut c_void,
                f32,
                *mut c_void,
            ) = std::mem::transmute(vtbl_slot(self.rt, 20));
            f(self.rt, &el, self.solid_brush, stroke_w, self.round_stroke);
        }
    }

    pub fn draw_line(&self, ax: f32, ay: f32, bx: f32, by: f32, col: ColorF, stroke_w: f32) {
        if col.a <= 0.001 || stroke_w <= 0.01 {
            return;
        }
        self.set_solid(col);
        unsafe {
            let f: unsafe extern "system" fn(
                *mut c_void,
                Point2F,
                Point2F,
                *mut c_void,
                f32,
                *mut c_void,
            ) = std::mem::transmute(vtbl_slot(self.rt, 15));
            f(
                self.rt,
                Point2F { x: ax, y: ay },
                Point2F { x: bx, y: by },
                self.solid_brush,
                stroke_w,
                self.round_stroke,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn draw_arc(
        &self,
        cx: f32,
        cy: f32,
        r: f32,
        start_rad: f32,
        sweep_rad: f32,
        col: ColorF,
        stroke_w: f32,
    ) {
        if col.a <= 0.001 || r <= 0.1 || sweep_rad.abs() < 0.001 {
            return;
        }
        if sweep_rad.abs() >= std::f32::consts::TAU - 0.002 {
            self.draw_circle(cx, cy, r, col, stroke_w);
            return;
        }
        let end_rad = start_rad + sweep_rad;
        let p0 = Point2F {
            x: cx + r * start_rad.cos(),
            y: cy + r * start_rad.sin(),
        };
        let p1 = Point2F {
            x: cx + r * end_rad.cos(),
            y: cy + r * end_rad.sin(),
        };
        let arc = D2D1_ARC_SEGMENT {
            point: p1,
            size: Point2F { x: r, y: r },
            rotation_angle: 0.0,
            sweep_direction: if sweep_rad >= 0.0 { 1 } else { 0 }, // 1 = CLOCKWISE
            arc_size: if sweep_rad.abs() > std::f32::consts::PI {
                1
            } else {
                0
            },
        };
        unsafe {
            let Some((geom, sink)) = self.open_path() else {
                return;
            };
            let f_begin: unsafe extern "system" fn(*mut c_void, Point2F, u32) =
                std::mem::transmute(vtbl_slot(sink, 5));
            let f_arc: unsafe extern "system" fn(*mut c_void, *const D2D1_ARC_SEGMENT) =
                std::mem::transmute(vtbl_slot(sink, 14));
            let f_end: unsafe extern "system" fn(*mut c_void, u32) =
                std::mem::transmute(vtbl_slot(sink, 8));
            let f_close: unsafe extern "system" fn(*mut c_void) -> HRESULT =
                std::mem::transmute(vtbl_slot(sink, 9));
            f_begin(sink, p0, 1); // HOLLOW
            f_arc(sink, &arc);
            f_end(sink, 0); // OPEN
            let _ = f_close(sink);
            com_release(sink);

            self.set_solid(col);
            let f_draw: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
                f32,
                *mut c_void,
            ) = std::mem::transmute(vtbl_slot(self.rt, 22));
            f_draw(self.rt, geom, self.solid_brush, stroke_w, self.round_stroke);
            com_release(geom);
        }
    }

    /// Draws a silky-smooth Catmull-Rom cubic Bezier ink stroke (with optional progressive
    /// `progress` in `0.0..=1.0` for official `InkPlayback` animation).
    pub fn draw_smooth_ink_stroke(
        &self,
        points: &[(f32, f32)],
        col: ColorF,
        stroke_w: f32,
        progress: f32,
    ) {
        if points.is_empty() || col.a <= 0.001 || stroke_w <= 0.01 {
            return;
        }
        let clipped = clip_polyline_by_progress(points, progress.clamp(0.0, 1.0));
        if clipped.is_empty() {
            return;
        }
        if clipped.len() == 1 {
            self.fill_circle(clipped[0].0, clipped[0].1, stroke_w * 0.5, col);
            return;
        }
        if clipped.len() == 2 {
            self.draw_line(
                clipped[0].0,
                clipped[0].1,
                clipped[1].0,
                clipped[1].1,
                col,
                stroke_w,
            );
            return;
        }
        unsafe {
            let Some((geom, sink)) = self.open_path() else {
                return;
            };
            let f_begin: unsafe extern "system" fn(*mut c_void, Point2F, u32) =
                std::mem::transmute(vtbl_slot(sink, 5));
            let f_bez: unsafe extern "system" fn(*mut c_void, *const BezierSegment) =
                std::mem::transmute(vtbl_slot(sink, 11));
            let f_end: unsafe extern "system" fn(*mut c_void, u32) =
                std::mem::transmute(vtbl_slot(sink, 8));
            let f_close: unsafe extern "system" fn(*mut c_void) -> HRESULT =
                std::mem::transmute(vtbl_slot(sink, 9));

            f_begin(
                sink,
                Point2F {
                    x: clipped[0].0,
                    y: clipped[0].1,
                },
                1,
            );
            let n = clipped.len();
            let is_closed_loop = progress >= 0.999
                && n >= 4
                && (clipped[0].0 - clipped[n - 1].0).hypot(clipped[0].1 - clipped[n - 1].1) <= 16.0;
            // Centripetal Catmull-Rom (alpha = 0.5) to Cubic Bezier conversion:
            // eliminates overshoot/hooks on unequal chord lengths (e.g. curved arrow shafts)
            // while preserving crisp corners (rect corners, V-arrowheads) when turn angle > ~70°.
            const SHARP_CORNER_DOT: f32 = 0.35;
            for i in 0..(n - 1) {
                let p1 = clipped[i];
                let p2 = clipped[i + 1];
                let d12 = (p2.0 - p1.0).hypot(p2.1 - p1.1).max(1e-3);
                let dt12 = d12.sqrt();
                let u1 = ((p2.0 - p1.0) / d12, (p2.1 - p1.1) / d12);

                let prev_opt = if i > 0 {
                    Some(clipped[i - 1])
                } else if is_closed_loop {
                    Some(clipped[n - 2])
                } else {
                    None
                };
                let c1 = if let Some(p0) = prev_opt {
                    let d01 = (p1.0 - p0.0).hypot(p1.1 - p0.1).max(1e-3);
                    let u0 = ((p1.0 - p0.0) / d01, (p1.1 - p0.1) / d01);
                    if u0.0 * u1.0 + u0.1 * u1.1 < SHARP_CORNER_DOT {
                        Point2F {
                            x: p1.0 + (p2.0 - p1.0) / 3.0,
                            y: p1.1 + (p2.1 - p1.1) / 3.0,
                        }
                    } else {
                        let dt01 = d01.sqrt();
                        let tx = ((p1.0 - p0.0) / dt01 - (p2.0 - p0.0) / (dt01 + dt12)
                            + (p2.0 - p1.0) / dt12)
                            * dt12;
                        let ty = ((p1.1 - p0.1) / dt01 - (p2.1 - p0.1) / (dt01 + dt12)
                            + (p2.1 - p1.1) / dt12)
                            * dt12;
                        Point2F {
                            x: p1.0 + tx / 3.0,
                            y: p1.1 + ty / 3.0,
                        }
                    }
                } else {
                    Point2F {
                        x: p1.0 + (p2.0 - p1.0) / 3.0,
                        y: p1.1 + (p2.1 - p1.1) / 3.0,
                    }
                };

                let next_opt = if i + 2 < n {
                    Some(clipped[i + 2])
                } else if is_closed_loop {
                    Some(clipped[1])
                } else {
                    None
                };
                let c2 = if let Some(p3) = next_opt {
                    let d23 = (p3.0 - p2.0).hypot(p3.1 - p2.1).max(1e-3);
                    let u2 = ((p3.0 - p2.0) / d23, (p3.1 - p2.1) / d23);
                    if u1.0 * u2.0 + u1.1 * u2.1 < SHARP_CORNER_DOT {
                        Point2F {
                            x: p2.0 - (p2.0 - p1.0) / 3.0,
                            y: p2.1 - (p2.1 - p1.1) / 3.0,
                        }
                    } else {
                        let dt23 = d23.sqrt();
                        let tx = ((p2.0 - p1.0) / dt12 - (p3.0 - p1.0) / (dt12 + dt23)
                            + (p3.0 - p2.0) / dt23)
                            * dt12;
                        let ty = ((p2.1 - p1.1) / dt12 - (p3.1 - p1.1) / (dt12 + dt23)
                            + (p3.1 - p2.1) / dt23)
                            * dt12;
                        Point2F {
                            x: p2.0 - tx / 3.0,
                            y: p2.1 - ty / 3.0,
                        }
                    }
                } else {
                    Point2F {
                        x: p2.0 - (p2.0 - p1.0) / 3.0,
                        y: p2.1 - (p2.1 - p1.1) / 3.0,
                    }
                };

                let seg = BezierSegment {
                    point1: c1,
                    point2: c2,
                    point3: Point2F { x: p2.0, y: p2.1 },
                };
                f_bez(sink, &seg);
            }
            f_end(sink, 0);
            let _ = f_close(sink);
            com_release(sink);

            self.set_solid(col);
            let f_draw: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
                f32,
                *mut c_void,
            ) = std::mem::transmute(vtbl_slot(self.rt, 22));
            f_draw(self.rt, geom, self.solid_brush, stroke_w, self.round_stroke);
            com_release(geom);
        }
    }

    /// Renders the EXACT official Skydive 6-petal Blossom + docked pointer silhouette
    /// from `Skydive.xaml` (`BLOSSOM_PATH`, `CURSOR_PATH`, `PigmentFill`, `EnergyFill`, `EdgeLight`).
    #[allow(clippy::too_many_arguments)]
    pub fn draw_official_blossom(
        &self,
        cx: f32,
        cy: f32,
        size: f32,
        angle_rad: f32,
        energy: f32,
        dark_theme: bool,
    ) {
        if self.blossom_geom.is_null() {
            return;
        }
        let e = energy.clamp(0.0, 1.0);
        let scale = size / 840.0;
        let xform =
            Matrix3x2F::translate_scale_rotate(cx, cy, scale, scale, angle_rad, 512.0, 512.0);
        let cursor_xform =
            Matrix3x2F::translate_scale_rotate(cx, cy, scale, scale, 0.0, 512.0, 512.0);

        let pigment = [
            (0.00, (200, 222, 241)),
            (0.18, (169, 203, 225)),
            (0.32, (152, 187, 212)),
            (0.50, (136, 167, 203)),
            (0.68, (122, 150, 194)),
            (0.85, (147, 173, 211)),
            (1.00, (180, 198, 222)),
        ];
        let active = [
            (0.00, (155, 227, 251)),
            (0.18, (99, 211, 251)),
            (0.32, (78, 202, 251)),
            (0.50, (55, 167, 251)),
            (0.68, (38, 129, 245)),
            (0.85, (75, 158, 248)),
            (1.00, (129, 188, 248)),
        ];
        let mut stops = Vec::with_capacity(7);
        for i in 0..7 {
            let (pos, p) = pigment[i];
            let (_, a) = active[i];
            let mix = |u: u8, v: u8| -> u8 {
                (u as f32 + (v as f32 - u as f32) * e).round().clamp(0.0, 255.0) as u8
            };
            stops.push(GradientStop {
                position: pos,
                color: ColorF::rgba(mix(p.0, a.0), mix(p.1, a.1), mix(p.2, a.2), 1.0),
            });
        }

        unsafe {
            let f_fill: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
                *mut c_void,
            ) = std::mem::transmute(vtbl_slot(self.rt, 23));
            let f_draw: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
                f32,
                *mut c_void,
            ) = std::mem::transmute(vtbl_slot(self.rt, 22));

            self.set_transform(&xform);
            if let Some(grad_brush) = self.create_linear_brush(
                Point2F { x: 512.0, y: 110.0 },
                Point2F { x: 512.0, y: 915.0 },
                &stops,
            ) {
                f_fill(self.rt, self.blossom_geom, grad_brush, ptr::null_mut());
                com_release(grad_brush);
            }

            // Soft radial edge light (`Skydive.xaml` `EdgeLight`: 0.54 -> 1.0 #58FFFFFF)
            let rad_stops = [
                GradientStop {
                    position: 0.54,
                    color: ColorF::rgba(255, 255, 255, 0.0),
                },
                GradientStop {
                    position: 1.0,
                    color: ColorF::rgba(255, 255, 255, 0.34),
                },
            ];
            if let Some(rad_brush) = self.create_radial_brush(
                Point2F { x: 512.0, y: 512.0 },
                410.0,
                410.0,
                &rad_stops,
            ) {
                f_fill(self.rt, self.blossom_geom, rad_brush, ptr::null_mut());
                com_release(rad_brush);
            }

            // Crisp hairline border (`FlyoutBorderThemeBrush`)
            let rim = if dark_theme {
                ColorF::rgba(255, 255, 255, 0.22)
            } else {
                ColorF::rgba(0, 0, 0, 0.12)
            };
            self.set_solid(rim);
            f_draw(
                self.rt,
                self.blossom_geom,
                self.solid_brush,
                (1.0 / scale).max(12.0),
                self.round_stroke,
            );

            // Docked inner Skydive pointer cursor (`CURSOR_PATH`, upright in center)
            if !self.cursor_geom.is_null() {
                self.set_transform(&cursor_xform);
                let cur_stops = [
                    GradientStop {
                        position: 0.0,
                        color: ColorF::rgba(255, 255, 255, 0.98),
                    },
                    GradientStop {
                        position: 1.0,
                        color: ColorF::rgba(226, 238, 252, 0.92),
                    },
                ];
                if let Some(cb) = self.create_linear_brush(
                    Point2F { x: 380.0, y: 375.0 },
                    Point2F { x: 670.0, y: 690.0 },
                    &cur_stops,
                ) {
                    f_fill(self.rt, self.cursor_geom, cb, ptr::null_mut());
                    com_release(cb);
                }
            }
            self.set_transform(&Matrix3x2F::IDENTITY);
        }
    }

    /// Draws a rounded-cap Skydive-style chevron arrowhead at `tip` oriented along `(tip - tail)`.
    pub fn draw_arrowhead(
        &self,
        tail: (f32, f32),
        tip: (f32, f32),
        col: ColorF,
        stroke_w: f32,
        scale_k: f32,
    ) {
        let dx = tip.0 - tail.0;
        let dy = tip.1 - tail.1;
        let len = dx.hypot(dy);
        if len < 1.0 || col.a <= 0.002 || scale_k <= 0.02 {
            return;
        }
        let ux = dx / len;
        let uy = dy / len;
        let head_len = (stroke_w * 3.15).clamp(11.0, 22.0) * scale_k.clamp(0.0, 1.15);
        let wing_angle = 28.5f32.to_radians();
        let (sa, ca) = wing_angle.sin_cos();
        // Rotate (-ux, -uy) by +wing_angle and -wing_angle
        let lx = tip.0 + (-ux * ca + uy * sa) * head_len;
        let ly = tip.1 + (-ux * sa - uy * ca) * head_len;
        let rx = tip.0 + (-ux * ca - uy * sa) * head_len;
        let ry = tip.1 + (ux * sa - uy * ca) * head_len;
        self.draw_line(lx, ly, tip.0, tip.1, col, stroke_w);
        self.draw_line(rx, ry, tip.0, tip.1, col, stroke_w);
    }

    /// Renders the official Skydive CUA branded pointer (`CURSOR_PATH`) with soft drop shadow,
    /// high-contrast luminous rim, subtle sky-blue sheen, and click/drag press ring.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_official_cua_pointer(
        &self,
        x: f32,
        y: f32,
        size: f32,
        angle_deg: f32,
        alpha: f32,
        press_scale: f32,
        pressing: bool,
    ) {
        if self.cursor_geom.is_null() || alpha <= 0.01 {
            return;
        }
        let a = alpha.clamp(0.0, 1.0);
        let sc = press_scale.clamp(0.75, 1.15);
        let scale = (size * sc) / 310.0;
        let rad = angle_deg.to_radians();

        // Subtle glowing cyan touch ring at the hotspot tip during click/drag
        if pressing {
            self.fill_circle(x, y, 8.5 * sc, ColorF::rgba(146, 199, 249, 0.24 * a));
            self.draw_circle(x, y, 8.5 * sc, ColorF::rgba(146, 199, 249, 0.72 * a), 1.3);
        }

        let shadow_xform = Matrix3x2F::translate_scale_rotate(
            x + 1.6,
            y + 2.6,
            scale * 1.03,
            scale * 1.03,
            rad,
            395.0,
            390.0,
        );
        let xform = Matrix3x2F::translate_scale_rotate(
            x, y, scale, scale, rad, 395.0, 390.0,
        );
        unsafe {
            let f_fill: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
                *mut c_void,
            ) = std::mem::transmute(vtbl_slot(self.rt, 23));
            let f_draw: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
                f32,
                *mut c_void,
            ) = std::mem::transmute(vtbl_slot(self.rt, 22));

            // 1. Soft offset drop shadow for crisp separation over light & dark screens
            self.set_transform(&shadow_xform);
            self.set_solid(ColorF::rgba(0, 0, 0, 0.30 * a));
            f_fill(self.rt, self.cursor_geom, self.solid_brush, ptr::null_mut());

            // 2. Main obsidian-to-sapphire gradient pointer body
            self.set_transform(&xform);
            let stops = [
                GradientStop {
                    position: 0.0,
                    color: ColorF::rgba(22, 34, 58, 0.96 * a),
                },
                GradientStop {
                    position: 0.55,
                    color: ColorF::rgba(14, 24, 44, 0.96 * a),
                },
                GradientStop {
                    position: 1.0,
                    color: ColorF::rgba(36, 86, 152, 0.94 * a),
                },
            ];
            if let Some(gb) = self.create_linear_brush(
                Point2F { x: 390.0, y: 385.0 },
                Point2F { x: 660.0, y: 690.0 },
                &stops,
            ) {
                f_fill(self.rt, self.cursor_geom, gb, ptr::null_mut());
                com_release(gb);
            } else {
                self.set_solid(ColorF::rgba(14, 24, 44, 0.96 * a));
                f_fill(self.rt, self.cursor_geom, self.solid_brush, ptr::null_mut());
            }

            // 3. Crisp luminous white rim with subtle cyan tint on press
            let rim = if pressing {
                ColorF::rgba(190, 236, 255, 0.98 * a)
            } else {
                ColorF::rgba(246, 251, 255, 0.98 * a)
            };
            self.set_solid(rim);
            f_draw(
                self.rt,
                self.cursor_geom,
                self.solid_brush,
                (1.85 / scale).max(14.0),
                self.round_stroke,
            );
            self.set_transform(&Matrix3x2F::IDENTITY);
        }
    }

    /// Renders the official Skydive rotated cursor cue (`CURSOR_PATH`) at screen coords.
    pub fn draw_official_cursor_cue(&self, x: f32, y: f32, size: f32, angle_deg: f32) {
        self.draw_official_cua_pointer(x, y, size, angle_deg, 1.0, 1.0, false);
    }

    /// Measures text with DirectWrite using the native Windows 11 font stack + automatic CJK fallback.
    #[allow(clippy::too_many_arguments)]
    pub fn measure_text(
        &self,
        text: &str,
        size_px: f32,
        weight: u32,
        max_width: f32,
        max_height: f32,
        wrap: bool,
    ) -> DWriteTextMetrics {
        if text.is_empty() {
            return DWriteTextMetrics::default();
        }
        unsafe {
            let Some(layout) = self.create_text_layout(
                text,
                size_px,
                weight,
                max_width.max(1.0),
                max_height.max(1.0),
                TextAlign::Leading,
                ParagraphAlign::Near,
                wrap,
                false,
            ) else {
                return DWriteTextMetrics::default();
            };
            let mut m = DWriteTextMetrics::default();
            let f_metrics: unsafe extern "system" fn(
                *mut c_void,
                *mut DWriteTextMetrics,
            ) -> HRESULT = std::mem::transmute(vtbl_slot(layout, 60));
            let _ = f_metrics(layout, &mut m);
            com_release(layout);
            m
        }
    }

/// `D2D1_DRAW_TEXT_OPTIONS_CLIP (0x2) | D2D1_DRAW_TEXT_OPTIONS_ENABLE_COLOR_FONT (0x4)`:
/// enables full-color Windows `Segoe UI Emoji` (COLRv1 / COLRv0) glyph rendering alongside clipping.
const D2D1_DRAW_TEXT_OPTIONS_CLIP_COLOR: u32 = 0x0000_0002 | 0x0000_0004;

    /// Draws DirectWrite anti-aliased text (including full-color emoji) inside `(x, y, w, h)`.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_text(
        &self,
        text: &str,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        size_px: f32,
        weight: u32,
        col: ColorF,
        align: TextAlign,
        valign: ParagraphAlign,
        wrap: bool,
        ellipsis: bool,
    ) {
        if text.is_empty() || col.a <= 0.002 || w <= 1.0 || h <= 1.0 {
            return;
        }
        unsafe {
            let Some(layout) = self.create_text_layout(
                text, size_px, weight, w, h, align, valign, wrap, ellipsis,
            ) else {
                return;
            };
            self.set_solid(col);
            let f_draw: unsafe extern "system" fn(
                *mut c_void,
                Point2F,
                *mut c_void,
                *mut c_void,
                u32,
            ) = std::mem::transmute(vtbl_slot(self.rt, 28));
            f_draw(
                self.rt,
                Point2F { x, y },
                layout,
                self.solid_brush,
                Self::D2D1_DRAW_TEXT_OPTIONS_CLIP_COLOR,
            );
            com_release(layout);
        }
    }

    /// Draws DirectWrite text with an authentic horizontal sweeping shimmer brush
    /// (`TaskWorkingTitle.xaml`: 3.6s cycle, 2.4s left-to-right dim band + 1.2s rest).
    #[allow(clippy::too_many_arguments)]
    pub fn draw_shimmer_text(
        &self,
        text: &str,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        size_px: f32,
        weight: u32,
        rgb: (u8, u8, u8),
        cycle_secs: f32,
    ) {
        if text.is_empty() || w <= 1.0 || h <= 1.0 {
            return;
        }
        // 3.6s total cycle: 0..2.4s sweeps shimmer band across text, 2.4..3.6s rests at full opacity
        let t = cycle_secs.rem_euclid(3.6);
        let base_a = 0.88f32;
        if t >= 2.4 {
            self.draw_text(
                text,
                x,
                y,
                w,
                h,
                size_px,
                weight,
                ColorF::rgba(rgb.0, rgb.1, rgb.2, base_a),
                TextAlign::Leading,
                ParagraphAlign::Center,
                false,
                true,
            );
            return;
        }
        let p = (t / 2.4).clamp(0.0, 1.0);
        let band_center = -0.22 + p * 1.44;
        let stop_at = |offset: f32| -> GradientStop {
            let d = ((offset - band_center) / 0.24).abs().clamp(0.0, 1.0);
            let dip = (1.0 - d) * (1.0 - d);
            let a = base_a * (1.0 - 0.56 * dip);
            GradientStop {
                position: offset,
                color: ColorF::rgba(rgb.0, rgb.1, rgb.2, a),
            }
        };
        let stops = [
            stop_at(0.0),
            stop_at(0.2),
            stop_at(0.4),
            stop_at(0.6),
            stop_at(0.8),
            stop_at(1.0),
        ];
        unsafe {
            let Some(layout) = self.create_text_layout(
                text,
                size_px,
                weight,
                w,
                h,
                TextAlign::Leading,
                ParagraphAlign::Center,
                false,
                true,
            ) else {
                return;
            };
            let Some(brush) = self.create_linear_brush(
                Point2F { x, y },
                Point2F { x: x + w, y },
                &stops,
            ) else {
                com_release(layout);
                return;
            };
            let f_draw: unsafe extern "system" fn(
                *mut c_void,
                Point2F,
                *mut c_void,
                *mut c_void,
                u32,
            ) = std::mem::transmute(vtbl_slot(self.rt, 28));
            f_draw(
                self.rt,
                Point2F { x, y },
                layout,
                brush,
                Self::D2D1_DRAW_TEXT_OPTIONS_CLIP_COLOR,
            );
            com_release(brush);
            com_release(layout);
        }
    }

    unsafe fn create_linear_brush(
        &self,
        start: Point2F,
        end: Point2F,
        stops: &[GradientStop],
    ) -> Option<*mut c_void> {
        let mut coll: *mut c_void = ptr::null_mut();
        let f_coll: unsafe extern "system" fn(
            *mut c_void,
            *const GradientStop,
            u32,
            u32,
            u32,
            *mut *mut c_void,
        ) -> HRESULT = std::mem::transmute(vtbl_slot(self.rt, 9));
        let hr = f_coll(self.rt, stops.as_ptr(), stops.len() as u32, 0, 0, &mut coll);
        if hr < 0 || coll.is_null() {
            return None;
        }
        let lg = D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES {
            start_point: start,
            end_point: end,
        };
        let mut brush: *mut c_void = ptr::null_mut();
        let f_lg: unsafe extern "system" fn(
            *mut c_void,
            *const D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES,
            *const D2D1_BRUSH_PROPERTIES,
            *mut c_void,
            *mut *mut c_void,
        ) -> HRESULT = std::mem::transmute(vtbl_slot(self.rt, 10));
        let hr = f_lg(self.rt, &lg, ptr::null(), coll, &mut brush);
        com_release(coll);
        if hr < 0 || brush.is_null() {
            None
        } else {
            Some(brush)
        }
    }

    unsafe fn create_radial_brush(
        &self,
        center: Point2F,
        rx: f32,
        ry: f32,
        stops: &[GradientStop],
    ) -> Option<*mut c_void> {
        let mut coll: *mut c_void = ptr::null_mut();
        let f_coll: unsafe extern "system" fn(
            *mut c_void,
            *const GradientStop,
            u32,
            u32,
            u32,
            *mut *mut c_void,
        ) -> HRESULT = std::mem::transmute(vtbl_slot(self.rt, 9));
        let hr = f_coll(self.rt, stops.as_ptr(), stops.len() as u32, 0, 0, &mut coll);
        if hr < 0 || coll.is_null() {
            return None;
        }
        let rg = D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES {
            center,
            origin_offset: Point2F { x: 0.0, y: 0.0 },
            radius_x: rx,
            radius_y: ry,
        };
        let mut brush: *mut c_void = ptr::null_mut();
        let f_rg: unsafe extern "system" fn(
            *mut c_void,
            *const D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES,
            *const D2D1_BRUSH_PROPERTIES,
            *mut c_void,
            *mut *mut c_void,
        ) -> HRESULT = std::mem::transmute(vtbl_slot(self.rt, 11));
        let hr = f_rg(self.rt, &rg, ptr::null(), coll, &mut brush);
        com_release(coll);
        if hr < 0 || brush.is_null() {
            None
        } else {
            Some(brush)
        }
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn create_text_layout(
        &self,
        text: &str,
        size_px: f32,
        weight: u32,
        max_width: f32,
        max_height: f32,
        align: TextAlign,
        valign: ParagraphAlign,
        wrap: bool,
        ellipsis: bool,
    ) -> Option<*mut c_void> {
        let family_w = win32::wide(&self.primary_font);
        // Empty locale matches official `Skydive.exe` (`IDWriteFactory::CreateTextFormat` with `L""`),
        // letting DirectWrite map `"Segoe UI"` Latin + native `"Microsoft YaHei UI"` CJK fallback identically.
        let locale_w = win32::wide("");
        let mut fmt: *mut c_void = ptr::null_mut();
        let f_fmt: unsafe extern "system" fn(
            *mut c_void,
            *const u16,
            *mut c_void,
            u32,
            u32,
            u32,
            f32,
            *const u16,
            *mut *mut c_void,
        ) -> HRESULT = std::mem::transmute(vtbl_slot(self.dwrite_factory, 15));
        let hr = f_fmt(
            self.dwrite_factory,
            family_w.as_ptr(),
            ptr::null_mut(),
            weight,
            0, // DWRITE_FONT_STYLE_NORMAL
            5, // DWRITE_FONT_STRETCH_NORMAL
            size_px.max(8.0),
            locale_w.as_ptr(),
            &mut fmt,
        );
        if hr < 0 || fmt.is_null() {
            return None;
        }

        let ta = match align {
            TextAlign::Leading => 0u32,
            TextAlign::Trailing => 1u32,
            TextAlign::Center => 2u32,
        };
        let pa = match valign {
            ParagraphAlign::Near => 0u32,
            ParagraphAlign::Far => 1u32,
            ParagraphAlign::Center => 2u32,
        };
        let f_ta: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT =
            std::mem::transmute(vtbl_slot(fmt, 3));
        let f_pa: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT =
            std::mem::transmute(vtbl_slot(fmt, 4));
        let f_wrap: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT =
            std::mem::transmute(vtbl_slot(fmt, 5));
        let _ = f_ta(fmt, ta);
        let _ = f_pa(fmt, pa);
        let _ = f_wrap(fmt, if wrap { 0 } else { 1 }); // 0=WRAP, 1=NO_WRAP

        if ellipsis {
            let mut sign: *mut c_void = ptr::null_mut();
            let f_ell: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                *mut *mut c_void,
            ) -> HRESULT = std::mem::transmute(vtbl_slot(self.dwrite_factory, 20));
            if f_ell(self.dwrite_factory, fmt, &mut sign) >= 0 && !sign.is_null() {
                let trim = DWriteTrimming {
                    granularity: 1, // DWRITE_TRIMMING_GRANULARITY_CHARACTER
                    delimiter: 0,
                    delimiter_count: 0,
                };
                let f_trim: unsafe extern "system" fn(
                    *mut c_void,
                    *const DWriteTrimming,
                    *mut c_void,
                ) -> HRESULT = std::mem::transmute(vtbl_slot(fmt, 9));
                let _ = f_trim(fmt, &trim, sign);
                com_release(sign);
            }
        }

        let u16s: Vec<u16> = text.encode_utf16().collect();
        let mut layout: *mut c_void = ptr::null_mut();
        let f_lay: unsafe extern "system" fn(
            *mut c_void,
            *const u16,
            u32,
            *mut c_void,
            f32,
            f32,
            *mut *mut c_void,
        ) -> HRESULT = std::mem::transmute(vtbl_slot(self.dwrite_factory, 18));
        let hr = f_lay(
            self.dwrite_factory,
            u16s.as_ptr(),
            u16s.len() as u32,
            fmt,
            max_width,
            max_height,
            &mut layout,
        );
        com_release(fmt);
        if hr < 0 || layout.is_null() {
            None
        } else {
            Some(layout)
        }
    }

    unsafe fn open_path(&self) -> Option<(*mut c_void, *mut c_void)> {
        let mut geom: *mut c_void = ptr::null_mut();
        let f_pg: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT =
            std::mem::transmute(vtbl_slot(self.d2d_factory, 10));
        if f_pg(self.d2d_factory, &mut geom) < 0 || geom.is_null() {
            return None;
        }
        let mut sink: *mut c_void = ptr::null_mut();
        let f_open: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT =
            std::mem::transmute(vtbl_slot(geom, 17));
        if f_open(geom, &mut sink) < 0 || sink.is_null() {
            com_release(geom);
            return None;
        }
        Some((geom, sink))
    }

    /// Official 6-petal Skydive Blossom geometry (`Skydive.xaml` `BLOSSOM_PATH`, 1024×1024 coords).
    unsafe fn build_official_blossom_geometry(&self) -> *mut c_void {
        let Some((geom, sink)) = self.open_path() else {
            return ptr::null_mut();
        };
        let f_begin: unsafe extern "system" fn(*mut c_void, Point2F, u32) =
            std::mem::transmute(vtbl_slot(sink, 5));
        let f_line: unsafe extern "system" fn(*mut c_void, Point2F) =
            std::mem::transmute(vtbl_slot(sink, 10));
        let f_bez: unsafe extern "system" fn(*mut c_void, *const BezierSegment) =
            std::mem::transmute(vtbl_slot(sink, 11));
        let f_end: unsafe extern "system" fn(*mut c_void, u32) =
            std::mem::transmute(vtbl_slot(sink, 8));
        let f_close: unsafe extern "system" fn(*mut c_void) -> HRESULT =
            std::mem::transmute(vtbl_slot(sink, 9));

        let pt = |x, y| Point2F { x, y };
        let bez = |x1, y1, x2, y2, x3, y3| BezierSegment {
            point1: pt(x1, y1),
            point2: pt(x2, y2),
            point3: pt(x3, y3),
        };

        f_begin(sink, pt(603.7352, 168.2691), 0);
        let segs: &[BezierSegment] = &[
            bez(672.3632, 149.9571, 748.6122, 167.7181, 802.4442, 221.5511),
            bez(856.2792, 275.3871, 874.0383, 351.6401, 855.7263, 420.2621),
            bez(905.9042, 470.5430, 928.6432, 545.4551, 908.9392, 618.9971),
            bez(889.2372, 692.5351, 832.0832, 746.0431, 763.4942, 764.4971),
            bez(745.0424, 833.0842, 691.5383, 890.2382, 617.9963, 909.9402),
            bez(544.4603, 929.6442, 469.5424, 906.8972, 419.2664, 856.7292),
            bez(350.6382, 875.0411, 274.3892, 857.2801, 220.5552, 803.4491),
            bez(166.7222, 749.6131, 148.9592, 673.3581, 167.2722, 604.7361),
            bez(117.0972, 554.4591, 94.3573, 479.5491, 114.0602, 406.0071),
            bez(133.7632, 332.4691, 190.9202, 278.9611, 259.5062, 260.5071),
            bez(277.9592, 191.9221, 331.4612, 134.7651, 405.0052, 115.0621),
            bez(478.5472, 95.3547, 553.4572, 118.0991, 603.7352, 168.2691),
        ];
        for s in segs {
            f_bez(sink, s);
        }
        f_line(sink, pt(603.7352, 168.2691));
        f_end(sink, 1); // CLOSED
        let _ = f_close(sink);
        com_release(sink);
        geom
    }

    /// Official Skydive inner cursor silhouette (`Skydive.xaml` `CURSOR_PATH`, 1024×1024 coords).
    unsafe fn build_official_cursor_geometry(&self) -> *mut c_void {
        let Some((geom, sink)) = self.open_path() else {
            return ptr::null_mut();
        };
        let f_begin: unsafe extern "system" fn(*mut c_void, Point2F, u32) =
            std::mem::transmute(vtbl_slot(sink, 5));
        let f_line: unsafe extern "system" fn(*mut c_void, Point2F) =
            std::mem::transmute(vtbl_slot(sink, 10));
        let f_bez: unsafe extern "system" fn(*mut c_void, *const BezierSegment) =
            std::mem::transmute(vtbl_slot(sink, 11));
        let f_end: unsafe extern "system" fn(*mut c_void, u32) =
            std::mem::transmute(vtbl_slot(sink, 8));
        let f_close: unsafe extern "system" fn(*mut c_void) -> HRESULT =
            std::mem::transmute(vtbl_slot(sink, 9));

        let pt = |x, y| Point2F { x, y };
        let bez = |x1, y1, x2, y2, x3, y3| BezierSegment {
            point1: pt(x1, y1),
            point2: pt(x2, y2),
            point3: pt(x3, y3),
        };

        f_begin(sink, pt(429.5771, 379.5852), 0);
        f_bez(sink, &bez(401.7487, 369.9846, 375.3365, 397.6320, 384.5028, 426.7572));
        f_line(sink, pt(458.5244, 661.5854));
        f_bez(sink, &bez(468.7099, 693.8658, 511.4596, 696.2841, 524.9139, 665.3437));
        f_line(sink, pt(566.3625, 569.9222));
        f_line(sink, pt(657.5217, 526.5472));
        f_bez(sink, &bez(687.0926, 512.4712, 684.7969, 467.7263, 653.9500, 457.0638));
        f_line(sink, pt(429.5771, 379.5852));
        f_end(sink, 1); // CLOSED
        let _ = f_close(sink);
        com_release(sink);
        geom
    }
}

/// Matches official Windows `Skydive.exe` (`RasterInkLabelWindows.swift` + `Skydive.xaml`),
/// which uses `"Segoe UI"` across all DirectWrite & WinUI surfaces (with automatic Windows
/// `"Microsoft YaHei UI"` CJK fallback).
fn pick_native_ui_font() -> String {
    for cand in [
        "Segoe UI",
        "Segoe UI Variable Text",
        "Microsoft YaHei UI",
    ] {
        if win32::font_family_exists(cand) {
            return cand.to_string();
        }
    }
    "Segoe UI".to_string()
}

/// Clips a polyline to the first `progress` fraction (`0.0..=1.0`) of its arc length
/// for smooth official-style `InkPlayback` stroke drawing.
pub fn clip_polyline_by_progress(points: &[(f32, f32)], progress: f32) -> Vec<(f32, f32)> {
    if points.len() <= 1 || progress >= 0.999 {
        return points.to_vec();
    }
    if progress <= 0.001 {
        return vec![points[0]];
    }
    let mut total = 0.0f32;
    for seg in points.windows(2) {
        total += (seg[1].0 - seg[0].0).hypot(seg[1].1 - seg[0].1);
    }
    if total <= 0.01 {
        return points.to_vec();
    }
    let target = total * progress;
    let mut acc = 0.0f32;
    let mut out = vec![points[0]];
    for seg in points.windows(2) {
        let len = (seg[1].0 - seg[0].0).hypot(seg[1].1 - seg[0].1);
        if acc + len >= target {
            let frac = if len > 0.001 {
                ((target - acc) / len).clamp(0.0, 1.0)
            } else {
                1.0
            };
            out.push((
                seg[0].0 + (seg[1].0 - seg[0].0) * frac,
                seg[0].1 + (seg[1].1 - seg[0].1) * frac,
            ));
            break;
        }
        acc += len;
        out.push(seg[1]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn d2d_surface_renders_shapes_blossom_ink_and_cjk_text() {
        let mut surf = D2dSurface::new(320, 120).expect("Direct2D + DirectWrite init");
        let metrics = surf.measure_text("Control computer · 你好世界", 15.0, 500, 300.0, 40.0, false);
        assert!(metrics.width > 60.0, "expected positive text width, got {}", metrics.width);
        assert!(metrics.height > 10.0, "expected positive text height, got {}", metrics.height);

        surf.begin_draw().expect("begin_draw");
        surf.draw_soft_shadow_rounded_rect(12.0, 12.0, 296.0, 44.0, 22.0, 4.0, 10.0, (0, 0, 0), 0.30);
        surf.fill_rounded_rect(12.0, 12.0, 296.0, 44.0, 22.0, ColorF::rgba(44, 44, 44, 0.94));
        surf.draw_official_blossom(36.0, 34.0, 24.0, 0.2, 0.8, true);
        surf.draw_text(
            "Control computer · 你好世界",
            58.0,
            12.0,
            240.0,
            44.0,
            14.0,
            500,
            ColorF::rgba(245, 245, 245, 1.0),
            TextAlign::Leading,
            ParagraphAlign::Center,
            false,
            true,
        );
        surf.draw_smooth_ink_stroke(
            &[(20.0, 80.0), (90.0, 72.0), (180.0, 96.0), (280.0, 84.0)],
            ColorF::rgba(255, 204, 0, 0.65),
            12.0,
            0.75,
        );
        surf.end_draw().expect("end_draw");

        let non_zero = surf.pixels().iter().filter(|&&p| (p >> 24) > 10).count();
        assert!(
            non_zero > 5_000,
            "expected Direct2D to rasterize pill + blossom + text + stroke, got {} lit px",
            non_zero
        );
    }

    #[test]
    fn d2d_surface_renders_full_color_emoji() {
        let mut surf = D2dSurface::new(96, 96).expect("Direct2D + DirectWrite init");
        surf.begin_draw().expect("begin_draw");
        surf.draw_text(
            "😄",
            8.0,
            8.0,
            80.0,
            80.0,
            48.0,
            400,
            ColorF::rgba(20, 20, 20, 1.0),
            TextAlign::Center,
            ParagraphAlign::Center,
            false,
            false,
        );
        surf.end_draw().expect("end_draw");

        // Full-color Segoe UI Emoji produces vivid chromatic pixels (yellow face: R & G >> B),
        // whereas monochrome fallback produces only grayscale pixels (R == G == B).
        let chromatic_px = surf
            .pixels()
            .iter()
            .filter(|&&p| {
                let a = (p >> 24) & 0xFF;
                let r = (p >> 16) & 0xFF;
                let g = (p >> 8) & 0xFF;
                let b = p & 0xFF;
                a > 120 && (r.abs_diff(b) >= 40 || g.abs_diff(b) >= 40)
            })
            .count();
        assert!(
            chromatic_px > 100,
            "expected full-color emoji pixels with D2D1_DRAW_TEXT_OPTIONS_ENABLE_COLOR_FONT, got only {} chromatic px",
            chromatic_px
        );
    }

    #[test]
    fn clip_polyline_by_progress_interpolates_smoothly() {
        let pts = vec![(0.0, 0.0), (100.0, 0.0), (100.0, 100.0)];
        let half = clip_polyline_by_progress(&pts, 0.5);
        assert_eq!(half.len(), 2);
        assert!((half[1].0 - 100.0).abs() < 0.01);
        assert!((half[1].1 - 0.0).abs() < 0.01);

        let q3 = clip_polyline_by_progress(&pts, 0.75);
        assert_eq!(q3.len(), 3);
        assert!((q3[2].0 - 100.0).abs() < 0.01);
        assert!((q3[2].1 - 50.0).abs() < 0.01);
    }
}
