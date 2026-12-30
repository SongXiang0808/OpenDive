//! Full-screen transparent click-through visual annotation, RasterInk, CUA cursor & Confirm Target Ring overlay.
//!
//! Aligned with official `Skydive.exe` (`DrawingHostWindows`, `RasterInkViewWindows`, `ClickPausePillWindows`)
//! and verified Skydive wire semantics:
//! - `bg on [COLOR]` / `bg off`: controls per-label background fill on subsequent `text1` labels (no full-screen flash)
//! - `bg move` / `bg down [COLOR] [WIDTH]` / `bg up`: draws soft highlighter strokes underneath foreground ink & labels
//! - `text1`: groups consecutive stacked lines into unified Skydive-style rounded cards with word wrapping & auto-contrast
//! - `pen..pen7`: smooth anti-aliased polylines (including single-point dots)
//! - `eraser [WIDTH] X,Y ...`: spatial path erasure (erases only intersected labels/shapes and splits intersected strokes);
//!   full wipe is reserved for `clear` / `annotations.clear` (or an empty-points eraser)
//! - `selection X,Y ...` + `copy` / `cut` / `paste [X,Y]`: lasso selection & clipboard transform for ink primitives
//! - `angle`: rotated CUA pointer cue when non-zero
//! - `box`, `fill`, `rect`, `line`, `platter`, `circle`, `arc`, `polyline`, `label`, click ripples & confirm target reticle

use crate::platform::win32;
use crate::ui::d2d::{ColorF, D2dSurface, GradientStop, ParagraphAlign, Point2F, TextAlign};
use crate::ui::render::{parse_skydive_color, sd_segment};
use serde_json::{json, Value};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

static OVERLAY_HWND_RAW: AtomicIsize = AtomicIsize::new(0);
static OVERLAY_CONTROLLER: OnceLock<Arc<OverlayController>> = OnceLock::new();

pub fn overlay() -> Arc<OverlayController> {
    OVERLAY_CONTROLLER
        .get_or_init(|| Arc::new(OverlayController::new()))
        .clone()
}

pub fn is_overlay_hwnd(hwnd: win32::HWND) -> bool {
    let raw = OVERLAY_HWND_RAW.load(Ordering::Acquire);
    raw != 0 && hwnd as isize == raw
}

#[derive(Clone, Debug)]
pub enum DrawPrimitive {
    BgPolyline {
        id: Option<String>,
        points: Vec<(f32, f32)>,
        stroke: (u8, u8, u8, f32),
        width: f32,
    },
    Rect {
        id: Option<String>,
        x1: f32,
        y1: f32,
        x2: f32,
        y2: f32,
        fill: Option<(u8, u8, u8, f32)>,
        stroke: Option<(u8, u8, u8, f32)>,
        width: f32,
        radius: f32,
    },
    Circle {
        id: Option<String>,
        cx: f32,
        cy: f32,
        r: f32,
        fill: Option<(u8, u8, u8, f32)>,
        stroke: Option<(u8, u8, u8, f32)>,
        width: f32,
    },
    Arc {
        id: Option<String>,
        cx: f32,
        cy: f32,
        r: f32,
        start_deg: f32,
        end_deg: f32,
        stroke: (u8, u8, u8, f32),
        width: f32,
    },
    Polyline {
        id: Option<String>,
        points: Vec<(f32, f32)>,
        stroke: (u8, u8, u8, f32),
        width: f32,
    },
    Platter {
        id: Option<String>,
        x1: f32,
        y1: f32,
        x2: f32,
        y2: f32,
        tint: (u8, u8, u8, f32),
        radius: f32,
    },
    Label {
        id: Option<String>,
        x: f32,
        y: f32,
        text: String,
        color: (u8, u8, u8, f32),
        size: f32,
        emphasized: bool,
        bg: Option<(u8, u8, u8, f32)>,
    },
}

impl DrawPrimitive {
    fn id(&self) -> Option<&str> {
        match self {
            Self::BgPolyline { id, .. }
            | Self::Rect { id, .. }
            | Self::Circle { id, .. }
            | Self::Arc { id, .. }
            | Self::Polyline { id, .. }
            | Self::Platter { id, .. }
            | Self::Label { id, .. } => id.as_deref(),
        }
    }

    fn kind_name(&self) -> &'static str {
        match self {
            Self::BgPolyline { .. } => "bg_polyline",
            Self::Rect { .. } => "rect",
            Self::Circle { .. } => "circle",
            Self::Arc { .. } => "arc",
            Self::Polyline { .. } => "polyline",
            Self::Platter { .. } => "platter",
            Self::Label { .. } => "label",
        }
    }

    fn bounds(&self) -> (f32, f32, f32, f32) {
        match self {
            Self::BgPolyline { points, width, .. } | Self::Polyline { points, width, .. } => {
                let mut x0 = f32::INFINITY;
                let mut y0 = f32::INFINITY;
                let mut x1 = f32::NEG_INFINITY;
                let mut y1 = f32::NEG_INFINITY;
                for &(px, py) in points {
                    x0 = x0.min(px);
                    y0 = y0.min(py);
                    x1 = x1.max(px);
                    y1 = y1.max(py);
                }
                let pad = (*width * 0.5).max(2.0);
                (x0 - pad, y0 - pad, x1 + pad, y1 + pad)
            }
            Self::Rect { x1, y1, x2, y2, .. } | Self::Platter { x1, y1, x2, y2, .. } => {
                (x1.min(*x2), y1.min(*y2), x1.max(*x2), y1.max(*y2))
            }
            Self::Circle { cx, cy, r, .. } | Self::Arc { cx, cy, r, .. } => {
                (cx - r, cy - r, cx + r, cy + r)
            }
            Self::Label {
                x, y, text, size, ..
            } => {
                // Left-anchored hit-box matching official `RasterInkLabelWindows` & model `eraser` sweeps
                let est_chars = text.chars().count().max(2) as f32;
                let est_w = (est_chars * size * 0.72 + size * 1.4).clamp(64.0, 1100.0);
                let est_h = (size * 1.65).max(28.0);
                (
                    x - size * 0.6,
                    y - est_h * 0.5,
                    x + est_w,
                    y + est_h * 0.5,
                )
            }
        }
    }

    fn translated(&self, dx: f32, dy: f32) -> Self {
        match self {
            Self::BgPolyline {
                points,
                stroke,
                width,
                ..
            } => Self::BgPolyline {
                id: None,
                points: points.iter().map(|&(x, y)| (x + dx, y + dy)).collect(),
                stroke: *stroke,
                width: *width,
            },
            Self::Polyline {
                points,
                stroke,
                width,
                ..
            } => Self::Polyline {
                id: None,
                points: points.iter().map(|&(x, y)| (x + dx, y + dy)).collect(),
                stroke: *stroke,
                width: *width,
            },
            Self::Rect {
                x1,
                y1,
                x2,
                y2,
                fill,
                stroke,
                width,
                radius,
                ..
            } => Self::Rect {
                id: None,
                x1: x1 + dx,
                y1: y1 + dy,
                x2: x2 + dx,
                y2: y2 + dy,
                fill: *fill,
                stroke: *stroke,
                width: *width,
                radius: *radius,
            },
            Self::Platter {
                x1,
                y1,
                x2,
                y2,
                tint,
                radius,
                ..
            } => Self::Platter {
                id: None,
                x1: x1 + dx,
                y1: y1 + dy,
                x2: x2 + dx,
                y2: y2 + dy,
                tint: *tint,
                radius: *radius,
            },
            Self::Circle {
                cx,
                cy,
                r,
                fill,
                stroke,
                width,
                ..
            } => Self::Circle {
                id: None,
                cx: cx + dx,
                cy: cy + dy,
                r: *r,
                fill: *fill,
                stroke: *stroke,
                width: *width,
            },
            Self::Arc {
                cx,
                cy,
                r,
                start_deg,
                end_deg,
                stroke,
                width,
                ..
            } => Self::Arc {
                id: None,
                cx: cx + dx,
                cy: cy + dy,
                r: *r,
                start_deg: *start_deg,
                end_deg: *end_deg,
                stroke: *stroke,
                width: *width,
            },
            Self::Label {
                x,
                y,
                text,
                color,
                size,
                emphasized,
                bg,
                ..
            } => Self::Label {
                id: None,
                x: x + dx,
                y: y + dy,
                text: text.clone(),
                color: *color,
                size: *size,
                emphasized: *emphasized,
                bg: *bg,
            },
        }
    }
}

#[derive(Clone, Debug)]
pub struct ConfirmTargetRing {
    pub screen_x: f32,
    pub screen_y: f32,
    pub label: String,
    pub started: Instant,
    pub duration_ms: u64,
    pub critical: bool,
}

#[derive(Clone, Debug)]
struct ClickRipple {
    screen_x: f32,
    screen_y: f32,
    started: Instant,
    color: (u8, u8, u8),
}

#[derive(Default)]
struct OverlayScene {
    enabled: bool,
    in_capture: bool,
    show_cua_effects: bool,
    /// Active `bg on [COLOR]` label background color applied to subsequent `text1` labels.
    label_bg: Option<(u8, u8, u8, f32)>,
    /// Active `bg move/down/up` background highlighter pen cursor and pressed style.
    bg_pen_pos: Option<(f32, f32)>,
    bg_pen_down: Option<((u8, u8, u8, f32), f32)>,
    /// Brief visual lasso outline for `selection`.
    selection_poly: Option<(Vec<(f32, f32)>, Instant)>,
    selected_indices: Vec<usize>,
    clipboard: (Vec<DrawPrimitive>, (f32, f32)),
    primitives: Vec<DrawPrimitive>,
    primitive_times: Vec<Instant>,
    confirm_ring: Option<ConfirmTargetRing>,
    ripples: Vec<ClickRipple>,
    cursor_angle_deg: f32,
    cursor_pos: Option<(f32, f32, Instant)>,
    revision: u64,
}

impl OverlayScene {
    fn has_active_selection_visual(&self) -> bool {
        self.selection_poly
            .as_ref()
            .is_some_and(|(_, ts)| ts.elapsed() < Duration::from_millis(1600))
    }

    fn has_rotated_cursor(&self) -> bool {
        self.show_cua_effects
            && self.cursor_angle_deg.abs() > 0.5
            && self
                .cursor_pos
                .is_some_and(|(_, _, t)| t.elapsed() < Duration::from_secs(3))
    }

    fn is_empty(&self) -> bool {
        self.primitives.is_empty()
            && self.confirm_ring.is_none()
            && self.ripples.is_empty()
            && !self.has_active_selection_visual()
            && !self.has_rotated_cursor()
    }

    fn has_labels(&self) -> bool {
        self.primitives
            .iter()
            .any(|p| matches!(p, DrawPrimitive::Label { .. }))
    }

    fn has_active_primitive_animation(&self) -> bool {
        let now = Instant::now();
        self.primitive_times
            .iter()
            .any(|t| now.saturating_duration_since(*t) < Duration::from_millis(380))
    }

    fn upsert(&mut self, item: DrawPrimitive) {
        let now = Instant::now();
        if self.primitive_times.len() != self.primitives.len() {
            self.primitive_times.resize(self.primitives.len(), now);
        }
        if let Some(id) = item.id().map(str::to_string) {
            if let Some(pos) = self.primitives.iter().position(|p| p.id() == Some(id.as_str())) {
                // Preserve original creation timestamp so live `delta` text updates never re-pop
                self.primitives[pos] = item;
                self.revision = self.revision.wrapping_add(1);
                return;
            }
        }
        // Guard against duplicate ready-without-id after preview-with-id at the same spot
        if item.id().is_none() {
            if let DrawPrimitive::Label { x, y, text, .. } = &item {
                if let Some(pos) = self.primitives.iter().rposition(|p| match p {
                    DrawPrimitive::Label {
                        x: px,
                        y: py,
                        text: pt,
                        ..
                    } => (*px - *x).abs() < 4.0 && (*py - *y).abs() < 4.0 && pt == text,
                    _ => false,
                }) {
                    self.primitives[pos] = item;
                    self.revision = self.revision.wrapping_add(1);
                    return;
                }
            }
        }
        self.primitives.push(item);
        self.primitive_times.push(now);
        if self.primitives.len() > 256 {
            self.primitives.remove(0);
            self.primitive_times.remove(0);
        }
        self.revision = self.revision.wrapping_add(1);
    }

    /// Spatial path erasure: removes only labels/shapes touched by the eraser polyline,
    /// and splits touched `Polyline`/`BgPolyline` strokes into remaining non-erased segments.
    fn erase_along(&mut self, eraser_pts: &[(f32, f32)], radius: f32) -> bool {
        if eraser_pts.is_empty() {
            return false;
        }
        let now = Instant::now();
        if self.primitive_times.len() != self.primitives.len() {
            self.primitive_times.resize(self.primitives.len(), now);
        }
        let mut next = Vec::with_capacity(self.primitives.len());
        let mut next_times = Vec::with_capacity(self.primitives.len());
        let mut changed = false;
        let old_times: Vec<Instant> = self.primitive_times.drain(..).collect();

        for (prim, ts) in self.primitives.drain(..).zip(old_times.into_iter()) {
            match prim {
                DrawPrimitive::BgPolyline {
                    id,
                    points,
                    stroke,
                    width,
                } => {
                    let threshold = radius + width * 0.5;
                    let pieces = split_polyline_outside_eraser(&points, eraser_pts, threshold);
                    if pieces.len() == 1 && pieces[0].len() == points.len() {
                        next.push(DrawPrimitive::BgPolyline {
                            id,
                            points,
                            stroke,
                            width,
                        });
                        next_times.push(ts);
                    } else {
                        changed = true;
                        for seg in pieces {
                            next.push(DrawPrimitive::BgPolyline {
                                id: None,
                                points: seg,
                                stroke,
                                width,
                            });
                            next_times.push(ts);
                        }
                    }
                }
                DrawPrimitive::Polyline {
                    id,
                    points,
                    stroke,
                    width,
                } => {
                    let threshold = radius + width * 0.5;
                    let pieces = split_polyline_outside_eraser(&points, eraser_pts, threshold);
                    if pieces.len() == 1 && pieces[0].len() == points.len() {
                        next.push(DrawPrimitive::Polyline {
                            id,
                            points,
                            stroke,
                            width,
                        });
                        next_times.push(ts);
                    } else {
                        changed = true;
                        for seg in pieces {
                            next.push(DrawPrimitive::Polyline {
                                id: None,
                                points: seg,
                                stroke,
                                width,
                            });
                            next_times.push(ts);
                        }
                    }
                }
                other => {
                    let (x0, y0, x1, y1) = other.bounds();
                    if polyline_intersects_rect(
                        eraser_pts,
                        x0 - radius,
                        y0 - radius,
                        x1 + radius,
                        y1 + radius,
                    ) {
                        changed = true;
                    } else {
                        next.push(other);
                        next_times.push(ts);
                    }
                }
            }
        }

        self.primitives = next;
        self.primitive_times = next_times;
        if changed {
            self.selected_indices.clear();
            self.revision = self.revision.wrapping_add(1);
        }
        changed
    }
}

pub struct OverlayController {
    scene: Mutex<OverlayScene>,
    thread_started: AtomicBool,
}

impl OverlayController {
    fn new() -> Self {
        Self {
            scene: Mutex::new(OverlayScene {
                enabled: true,
                in_capture: true,
                show_cua_effects: true,
                ..Default::default()
            }),
            thread_started: AtomicBool::new(false),
        }
    }

    pub fn ensure_started(self: &Arc<Self>) {
        if !self.thread_started.swap(true, Ordering::AcqRel) {
            let me = self.clone();
            let _ = std::thread::Builder::new()
                .name("opendive-overlay".to_string())
                .spawn(move || run_overlay_loop(me));
        }
    }

    pub fn configure(&self, enabled: bool, in_capture: bool, show_cua_effects: bool) {
        if let Ok(mut s) = self.scene.lock() {
            s.enabled = enabled;
            s.in_capture = in_capture;
            s.show_cua_effects = show_cua_effects;
            s.revision = s.revision.wrapping_add(1);
        }
    }

    pub fn set_cursor_angle(&self, deg: f32) {
        if let Ok(mut s) = self.scene.lock() {
            s.cursor_angle_deg = deg.clamp(-360.0, 360.0);
            s.revision = s.revision.wrapping_add(1);
        }
    }

    pub fn trigger_click_ripple(self: &Arc<Self>, screen_x: i32, screen_y: i32, button: &str) {
        let should_run = self
            .scene
            .lock()
            .map(|s| s.enabled && s.show_cua_effects)
            .unwrap_or(false);
        if !should_run {
            return;
        }
        self.ensure_started();
        let col = match button {
            "right" => (255, 149, 0),
            "middle" => (175, 82, 222),
            _ => (146, 199, 249),
        };
        if let Ok(mut s) = self.scene.lock() {
            s.ripples.push(ClickRipple {
                screen_x: screen_x as f32,
                screen_y: screen_y as f32,
                started: Instant::now(),
                color: col,
            });
            s.cursor_pos = Some((screen_x as f32, screen_y as f32, Instant::now()));
            if s.ripples.len() > 16 {
                s.ripples.remove(0);
            }
            s.revision = s.revision.wrapping_add(1);
        }
    }

    pub fn set_confirm_ring(self: &Arc<Self>, ring: Option<ConfirmTargetRing>) {
        if ring.is_some() {
            self.ensure_started();
        }
        if let Ok(mut s) = self.scene.lock() {
            s.confirm_ring = ring;
            s.revision = s.revision.wrapping_add(1);
        }
    }

    pub fn clear_annotations(&self) {
        if let Ok(mut s) = self.scene.lock() {
            s.label_bg = None;
            s.bg_pen_pos = None;
            s.bg_pen_down = None;
            s.selection_poly = None;
            s.selected_indices.clear();
            s.primitives.clear();
            s.primitive_times.clear();
            s.revision = s.revision.wrapping_add(1);
        }
    }

    pub fn summary(&self) -> Value {
        if let Ok(s) = self.scene.lock() {
            let items: Vec<Value> = s
                .primitives
                .iter()
                .map(|p| {
                    json!({
                        "kind": p.kind_name(),
                        "id": p.id(),
                    })
                })
                .collect();
            json!({
                "enabled": s.enabled,
                "in_capture": s.in_capture,
                "count": s.primitives.len(),
                "has_label_bg": s.label_bg.is_some(),
                "has_confirm_ring": s.confirm_ring.is_some(),
                "cursor_angle_deg": s.cursor_angle_deg,
                "items": items,
            })
        } else {
            json!({ "count": 0, "items": [] })
        }
    }

    /// Parses and applies an official Skydive `DrawingScene` or `RasterInk` command onto the live screen overlay.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_command(
        self: &Arc<Self>,
        cmd: &Value,
        command_id: Option<&str>,
        frame_w: i32,
        frame_h: i32,
        screen_ox: i32,
        screen_oy: i32,
        screen_w: i32,
        screen_h: i32,
    ) -> Option<String> {
        let should_start = self.scene.lock().map(|s| s.enabled).unwrap_or(false);
        if should_start {
            self.ensure_started();
        }
        self.apply_command_to_scene(
            cmd,
            command_id,
            frame_w,
            frame_h,
            screen_ox,
            screen_oy,
            screen_w,
            screen_h,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_command_to_scene(
        &self,
        cmd: &Value,
        command_id: Option<&str>,
        frame_w: i32,
        frame_h: i32,
        screen_ox: i32,
        screen_oy: i32,
        screen_w: i32,
        screen_h: i32,
    ) -> Option<String> {
        let raw_type = cmd.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let ctype = raw_type.strip_prefix("computer.").unwrap_or(raw_type);

        let sx = |fx: f32| -> f32 {
            screen_ox as f32 + (fx / frame_w.max(1) as f32) * screen_w.max(1) as f32
        };
        let sy = |fy: f32| -> f32 {
            screen_oy as f32 + (fy / frame_h.max(1) as f32) * screen_h.max(1) as f32
        };
        let scale_r = screen_w.max(1) as f32 / frame_w.max(1) as f32;

        if ctype == "annotations.clear" || ctype == "clear" {
            self.clear_annotations();
            return Some(String::new());
        }

        if let Ok(s) = self.scene.lock() {
            if !s.enabled {
                return None;
            }
        }

        let id = cmd
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| command_id.map(str::to_string));

        let mut note_out: Option<String> = None;

        match ctype {
            "ink" => {
                let tool = cmd.get("tool").and_then(|v| v.as_str()).unwrap_or("pen");
                let gesture = cmd
                    .get("gesture")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();

                if tool == "clear" {
                    self.clear_annotations();
                    return Some(String::new());
                }
                if tool == "angle" {
                    let deg = read_num(cmd, &["angle", "degrees", "value"]).unwrap_or(0.0);
                    self.set_cursor_angle(deg);
                    return None;
                }
                if tool == "eraser" || tool == "erase" {
                    let pts: Vec<(f32, f32)> = parse_points_array(cmd.get("points"))
                        .into_iter()
                        .map(|(x, y)| (sx(x), sy(y)))
                        .collect();
                    if pts.is_empty() {
                        self.clear_annotations();
                        return Some(String::new());
                    }
                    let radius = cmd
                        .get("size")
                        .or_else(|| cmd.get("width"))
                        .and_then(|v| v.as_f64())
                        .map(|n| n as f32 * scale_r * 0.5)
                        .unwrap_or(28.0 * scale_r)
                        .clamp(16.0, 260.0);
                    if let Ok(mut s) = self.scene.lock() {
                        s.erase_along(&pts, radius);
                        if !s.has_labels() {
                            return Some(String::new());
                        }
                    }
                    return None;
                }
                if tool == "bg" {
                    let pts: Vec<(f32, f32)> = parse_points_array(cmd.get("points"))
                        .into_iter()
                        .map(|(x, y)| (sx(x), sy(y)))
                        .collect();
                    if let Ok(mut s) = self.scene.lock() {
                        match gesture.as_str() {
                            "off" => {
                                s.label_bg = None;
                                s.bg_pen_down = None;
                            }
                            "on" | "" => {
                                // Official Skydive `bg on [COLOR]` sets the background pill color
                                // for subsequent `text1` captions — never a full-screen dim curtain.
                                let col = parse_skydive_color(
                                    cmd.get("color").and_then(|v| v.as_str()),
                                    (18, 22, 30, 0.90),
                                );
                                s.label_bg =
                                    Some((col.0, col.1, col.2, col.3.clamp(0.78, 0.95)));
                            }
                            "down" => {
                                let col = parse_skydive_color(
                                    cmd.get("color").and_then(|v| v.as_str()),
                                    (250, 204, 21, 0.40),
                                );
                                let width = cmd
                                    .get("size")
                                    .or_else(|| cmd.get("width"))
                                    .and_then(|v| v.as_f64())
                                    .map(|n| n as f32 * scale_r)
                                    .unwrap_or(26.0 * scale_r)
                                    .clamp(6.0, 140.0);
                                let hl_col = (col.0, col.1, col.2, col.3.min(0.42));
                                s.bg_pen_down = Some((hl_col, width));
                                if !pts.is_empty() {
                                    let mut stroke_pts = Vec::with_capacity(pts.len() + 1);
                                    if let Some(prev) = s.bg_pen_pos {
                                        stroke_pts.push(prev);
                                    }
                                    stroke_pts.extend(pts.iter().copied());
                                    s.bg_pen_pos = pts.last().copied();
                                    s.upsert(DrawPrimitive::BgPolyline {
                                        id,
                                        points: stroke_pts,
                                        stroke: hl_col,
                                        width,
                                    });
                                } else if let Some(pos) = s.bg_pen_pos {
                                    s.upsert(DrawPrimitive::BgPolyline {
                                        id,
                                        points: vec![pos, (pos.0 + 0.5, pos.1)],
                                        stroke: hl_col,
                                        width,
                                    });
                                }
                            }
                            "move" => {
                                if !pts.is_empty() {
                                    if let Some((hl_col, width)) = s.bg_pen_down {
                                        let mut stroke_pts = Vec::with_capacity(pts.len() + 1);
                                        if let Some(prev) = s.bg_pen_pos {
                                            stroke_pts.push(prev);
                                        }
                                        stroke_pts.extend(pts.iter().copied());
                                        if stroke_pts.len() >= 2 {
                                            s.upsert(DrawPrimitive::BgPolyline {
                                                id,
                                                points: stroke_pts,
                                                stroke: hl_col,
                                                width,
                                            });
                                        }
                                    }
                                    s.bg_pen_pos = pts.last().copied();
                                }
                            }
                            "up" => {
                                s.bg_pen_down = None;
                            }
                            _ => {}
                        }
                    }
                    return None;
                }
                if tool == "selection" {
                    let pts: Vec<(f32, f32)> = parse_points_array(cmd.get("points"))
                        .into_iter()
                        .map(|(x, y)| (sx(x), sy(y)))
                        .collect();
                    if let Ok(mut s) = self.scene.lock() {
                        match gesture.as_str() {
                            "copy" => {
                                let picked: Vec<DrawPrimitive> = s
                                    .selected_indices
                                    .iter()
                                    .filter_map(|&idx| s.primitives.get(idx).cloned())
                                    .collect();
                                if !picked.is_empty() {
                                    let anchor = primitives_centroid(&picked);
                                    s.clipboard = (picked, anchor);
                                }
                            }
                            "cut" => {
                                let picked: Vec<DrawPrimitive> = s
                                    .selected_indices
                                    .iter()
                                    .filter_map(|&idx| s.primitives.get(idx).cloned())
                                    .collect();
                                if !picked.is_empty() {
                                    let anchor = primitives_centroid(&picked);
                                    s.clipboard = (picked, anchor);
                                    let sel = s.selected_indices.clone();
                                    let mut idx = 0usize;
                                    let keep_mask: Vec<bool> = (0..s.primitives.len())
                                        .map(|i| !sel.contains(&i))
                                        .collect();
                                    s.primitives.retain(|_| {
                                        let keep = keep_mask.get(idx).copied().unwrap_or(true);
                                        idx += 1;
                                        keep
                                    });
                                    idx = 0;
                                    s.primitive_times.retain(|_| {
                                        let keep = keep_mask.get(idx).copied().unwrap_or(true);
                                        idx += 1;
                                        keep
                                    });
                                    s.selected_indices.clear();
                                    s.selection_poly = None;
                                    s.revision = s.revision.wrapping_add(1);
                                }
                            }
                            "paste" => {
                                let (items, (cx, cy)) = s.clipboard.clone();
                                if !items.is_empty() {
                                    let (tx, ty) =
                                        pts.first().copied().unwrap_or((cx + 28.0, cy + 28.0));
                                    let (dx, dy) = (tx - cx, ty - cy);
                                    for item in items {
                                        s.upsert(item.translated(dx, dy));
                                    }
                                }
                            }
                            _ => {
                                if pts.len() >= 2 {
                                    let (rx0, ry0, rx1, ry1) = points_bbox(&pts);
                                    let mut chosen = Vec::new();
                                    for (i, prim) in s.primitives.iter().enumerate() {
                                        let (px0, py0, px1, py1) = prim.bounds();
                                        if px0 <= rx1 && px1 >= rx0 && py0 <= ry1 && py1 >= ry0 {
                                            chosen.push(i);
                                        }
                                    }
                                    s.selected_indices = chosen;
                                    s.selection_poly = Some((pts, Instant::now()));
                                    s.revision = s.revision.wrapping_add(1);
                                }
                            }
                        }
                    }
                    return None;
                }
                if tool == "text1" {
                    let txt = cmd
                        .get("text")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    let pts = parse_points_array(cmd.get("points"));
                    let (px, py) = pts
                        .first()
                        .copied()
                        .unwrap_or((frame_w as f32 * 0.5, frame_h as f32 * 0.82));
                    let col = parse_skydive_color(
                        cmd.get("color").and_then(|v| v.as_str()),
                        (250, 252, 255, 0.96),
                    );
                    let raw_size = cmd.get("size").and_then(|v| v.as_f64()).unwrap_or(20.0) as f32;
                    let scaled_size = (raw_size * scale_r * 0.64).clamp(15.0, 44.0);
                    if !txt.is_empty() {
                        note_out = Some(txt.clone());
                        if let Ok(mut s) = self.scene.lock() {
                            let active_bg = s.label_bg;
                            s.upsert(DrawPrimitive::Label {
                                id,
                                x: sx(px),
                                y: sy(py),
                                text: txt,
                                color: col,
                                size: scaled_size,
                                emphasized: false,
                                bg: active_bg,
                            });
                        }
                    }
                    return note_out;
                }
                // pen..pen7 freehand strokes (supports single-point dots as well as polylines)
                let pts: Vec<(f32, f32)> = parse_points_array(cmd.get("points"))
                    .into_iter()
                    .map(|(x, y)| (sx(x), sy(y)))
                    .collect();
                if !pts.is_empty() {
                    let col = parse_skydive_color(
                        cmd.get("color").and_then(|v| v.as_str()),
                        (56, 189, 248, 0.92),
                    );
                    let base_w = match tool {
                        "pen2" => 2.5,
                        "pen3" => 4.5,
                        "pen4" => 7.0,
                        "pen5" => 10.0,
                        "pen6" => 14.0,
                        "pen7" => 18.0,
                        _ => 3.5,
                    };
                    let width = cmd
                        .get("width")
                        .or_else(|| cmd.get("size"))
                        .and_then(|v| v.as_f64())
                        .map(|n| n as f32)
                        .unwrap_or(base_w)
                        * scale_r;
                    let stroke_pts = if pts.len() == 1 {
                        vec![pts[0], (pts[0].0 + 0.5, pts[0].1)]
                    } else {
                        pts
                    };
                    if let Ok(mut s) = self.scene.lock() {
                        s.upsert(DrawPrimitive::Polyline {
                            id,
                            points: stroke_pts,
                            stroke: col,
                            width: width.clamp(1.5, 40.0),
                        });
                    }
                }
            }
            "box" | "rect" | "fill" => {
                if let Some((x1, y1, x2, y2)) = parse_rect_bounds(cmd) {
                    let col = parse_skydive_color(
                        cmd.get("color").and_then(|v| v.as_str()),
                        (56, 189, 248, 0.90),
                    );
                    let fill_opt = if ctype == "fill" || cmd.get("fill").is_some() {
                        let f = parse_skydive_color(
                            cmd.get("fill").and_then(|v| v.as_str()),
                            (
                                col.0,
                                col.1,
                                col.2,
                                if ctype == "fill" { 0.34 } else { 0.22 },
                            ),
                        );
                        Some(f)
                    } else {
                        None
                    };
                    let stroke_opt = if ctype != "fill" || cmd.get("stroke").is_some() {
                        Some(parse_skydive_color(
                            cmd.get("stroke").and_then(|v| v.as_str()),
                            col,
                        ))
                    } else {
                        None
                    };
                    let width =
                        cmd.get("width").and_then(|v| v.as_f64()).unwrap_or(3.0) as f32 * scale_r;
                    let radius =
                        cmd.get("radius").and_then(|v| v.as_f64()).unwrap_or(6.0) as f32 * scale_r;
                    if let Ok(mut s) = self.scene.lock() {
                        s.upsert(DrawPrimitive::Rect {
                            id,
                            x1: sx(x1),
                            y1: sy(y1),
                            x2: sx(x2),
                            y2: sy(y2),
                            fill: fill_opt,
                            stroke: stroke_opt,
                            width: width.clamp(1.5, 24.0),
                            radius: radius.max(0.0),
                        });
                    }
                }
            }
            "platter" => {
                if let Some((x1, y1, x2, y2)) = parse_rect_bounds(cmd) {
                    let tint = parse_skydive_color(
                        cmd.get("tint")
                            .or_else(|| cmd.get("color"))
                            .and_then(|v| v.as_str()),
                        (24, 30, 42, 0.82),
                    );
                    let radius = cmd.get("radius").and_then(|v| v.as_f64()).unwrap_or(14.0) as f32
                        * scale_r;
                    if let Ok(mut s) = self.scene.lock() {
                        s.upsert(DrawPrimitive::Platter {
                            id,
                            x1: sx(x1),
                            y1: sy(y1),
                            x2: sx(x2),
                            y2: sy(y2),
                            tint,
                            radius: radius.max(0.0),
                        });
                    }
                }
            }
            "circle" => {
                let cx = read_num(cmd, &["cx", "x"]);
                let cy = read_num(cmd, &["cy", "y"]);
                let r = read_num(cmd, &["r", "radius"]).unwrap_or(24.0);
                if let (Some(cx), Some(cy)) = (cx, cy) {
                    let col = parse_skydive_color(
                        cmd.get("color").and_then(|v| v.as_str()),
                        (56, 189, 248, 0.92),
                    );
                    let fill = cmd
                        .get("fill")
                        .and_then(|v| v.as_str())
                        .map(|c| parse_skydive_color(Some(c), (col.0, col.1, col.2, 0.25)));
                    let stroke = Some(parse_skydive_color(
                        cmd.get("stroke").and_then(|v| v.as_str()),
                        col,
                    ));
                    let width =
                        cmd.get("width").and_then(|v| v.as_f64()).unwrap_or(3.0) as f32 * scale_r;
                    if let Ok(mut s) = self.scene.lock() {
                        s.upsert(DrawPrimitive::Circle {
                            id,
                            cx: sx(cx),
                            cy: sy(cy),
                            r: (r * scale_r).max(2.0),
                            fill,
                            stroke,
                            width: width.clamp(1.5, 24.0),
                        });
                    }
                }
            }
            "arc" => {
                let cx = read_num(cmd, &["cx", "x"]);
                let cy = read_num(cmd, &["cy", "y"]);
                let r = read_num(cmd, &["r", "radius"]).unwrap_or(24.0);
                let start = read_num(cmd, &["start", "start_angle"]).unwrap_or(0.0);
                let end = read_num(cmd, &["end", "end_angle"]).unwrap_or(180.0);
                if let (Some(cx), Some(cy)) = (cx, cy) {
                    let stroke = parse_skydive_color(
                        cmd.get("stroke")
                            .or_else(|| cmd.get("color"))
                            .and_then(|v| v.as_str()),
                        (56, 189, 248, 0.92),
                    );
                    let width =
                        cmd.get("width").and_then(|v| v.as_f64()).unwrap_or(3.0) as f32 * scale_r;
                    if let Ok(mut s) = self.scene.lock() {
                        s.upsert(DrawPrimitive::Arc {
                            id,
                            cx: sx(cx),
                            cy: sy(cy),
                            r: (r * scale_r).max(2.0),
                            start_deg: start,
                            end_deg: end,
                            stroke,
                            width: width.clamp(1.5, 24.0),
                        });
                    }
                }
            }
            "line" | "polyline" => {
                let mut pts = parse_points_array(cmd.get("points"));
                if pts.len() < 2 {
                    if let (Some(x1), Some(y1), Some(x2), Some(y2)) = (
                        read_num(cmd, &["x1"]),
                        read_num(cmd, &["y1"]),
                        read_num(cmd, &["x2"]),
                        read_num(cmd, &["y2"]),
                    ) {
                        pts = vec![(x1, y1), (x2, y2)];
                    }
                }
                let mapped: Vec<(f32, f32)> =
                    pts.into_iter().map(|(x, y)| (sx(x), sy(y))).collect();
                if mapped.len() >= 2 {
                    let stroke = parse_skydive_color(
                        cmd.get("stroke")
                            .or_else(|| cmd.get("color"))
                            .and_then(|v| v.as_str()),
                        (56, 189, 248, 0.92),
                    );
                    let width =
                        cmd.get("width").and_then(|v| v.as_f64()).unwrap_or(3.0) as f32 * scale_r;
                    if let Ok(mut s) = self.scene.lock() {
                        s.upsert(DrawPrimitive::Polyline {
                            id,
                            points: mapped,
                            stroke,
                            width: width.clamp(1.5, 24.0),
                        });
                    }
                }
            }
            "label" => {
                let txt = cmd
                    .get("text")
                    .or_else(|| cmd.get("title"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if !txt.is_empty() {
                    note_out = Some(txt.clone());
                    let x = read_num(cmd, &["x"]).unwrap_or(frame_w as f32 * 0.5);
                    let y = read_num(cmd, &["y"]).unwrap_or(frame_h as f32 * 0.12);
                    let color = parse_skydive_color(
                        cmd.get("color").and_then(|v| v.as_str()),
                        (250, 252, 255, 0.96),
                    );
                    let size = read_num(cmd, &["size"]).unwrap_or(18.0) * scale_r * 0.64;
                    let emphasized = cmd
                        .get("emphasized")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if let Ok(mut s) = self.scene.lock() {
                        let active_bg = s.label_bg;
                        s.upsert(DrawPrimitive::Label {
                            id,
                            x: sx(x),
                            y: sy(y),
                            text: txt,
                            color,
                            size: size.clamp(15.0, 44.0),
                            emphasized,
                            bg: active_bg,
                        });
                    }
                }
            }
            _ => {}
        }

        note_out
    }
}

fn points_bbox(pts: &[(f32, f32)]) -> (f32, f32, f32, f32) {
    let mut x0 = f32::INFINITY;
    let mut y0 = f32::INFINITY;
    let mut x1 = f32::NEG_INFINITY;
    let mut y1 = f32::NEG_INFINITY;
    for &(x, y) in pts {
        x0 = x0.min(x);
        y0 = y0.min(y);
        x1 = x1.max(x);
        y1 = y1.max(y);
    }
    (x0, y0, x1, y1)
}

fn primitives_centroid(prims: &[DrawPrimitive]) -> (f32, f32) {
    let mut x0 = f32::INFINITY;
    let mut y0 = f32::INFINITY;
    let mut x1 = f32::NEG_INFINITY;
    let mut y1 = f32::NEG_INFINITY;
    for p in prims {
        let (a, b, c, d) = p.bounds();
        x0 = x0.min(a);
        y0 = y0.min(b);
        x1 = x1.max(c);
        y1 = y1.max(d);
    }
    if x0.is_finite() && x1.is_finite() && y0.is_finite() && y1.is_finite() {
        ((x0 + x1) * 0.5, (y0 + y1) * 0.5)
    } else {
        (0.0, 0.0)
    }
}

fn point_to_polyline_dist(px: f32, py: f32, poly: &[(f32, f32)]) -> f32 {
    if poly.is_empty() {
        return f32::INFINITY;
    }
    if poly.len() == 1 {
        let dx = px - poly[0].0;
        let dy = py - poly[0].1;
        return (dx * dx + dy * dy).sqrt();
    }
    let mut best = f32::INFINITY;
    for seg in poly.windows(2) {
        let d = sd_segment(px, py, seg[0].0, seg[0].1, seg[1].0, seg[1].1);
        if d < best {
            best = d;
        }
    }
    best
}

fn polyline_intersects_rect(poly: &[(f32, f32)], x0: f32, y0: f32, x1: f32, y1: f32) -> bool {
    if poly.is_empty() {
        return false;
    }
    let contains = |x: f32, y: f32| x >= x0 && x <= x1 && y >= y0 && y <= y1;
    if poly.iter().any(|&(x, y)| contains(x, y)) {
        return true;
    }
    for seg in poly.windows(2) {
        let (ax, ay) = seg[0];
        let (bx, by) = seg[1];
        // Sample along the segment and check closest-point projection to rect corners/center
        let steps = (((bx - ax).hypot(by - ay) / 20.0).ceil() as usize).clamp(2, 64);
        for k in 0..=steps {
            let t = k as f32 / steps as f32;
            let px = ax + (bx - ax) * t;
            let py = ay + (by - ay) * t;
            if contains(px, py) {
                return true;
            }
        }
    }
    false
}

fn split_polyline_outside_eraser(
    points: &[(f32, f32)],
    eraser: &[(f32, f32)],
    threshold: f32,
) -> Vec<Vec<(f32, f32)>> {
    if points.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<Vec<(f32, f32)>> = Vec::new();
    let mut cur: Vec<(f32, f32)> = Vec::new();
    for &(px, py) in points {
        let hit = point_to_polyline_dist(px, py, eraser) <= threshold;
        if hit {
            if cur.len() >= 2 {
                out.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        } else {
            cur.push((px, py));
        }
    }
    if cur.len() >= 2 {
        out.push(cur);
    }
    out
}

#[derive(Clone, Debug)]
struct LabelCardItem<'a> {
    x: f32,
    y: f32,
    text: &'a str,
    color: (u8, u8, u8, f32),
    size: f32,
    emphasized: bool,
    bg: Option<(u8, u8, u8, f32)>,
}

/// Groups consecutive stacked `Label` primitives into unified Skydive-style multi-line rounded cards.
fn group_labels_into_cards<'a>(labels: &[LabelCardItem<'a>]) -> Vec<Vec<LabelCardItem<'a>>> {
    let mut cards: Vec<Vec<LabelCardItem<'a>>> = Vec::new();
    for item in labels {
        let can_merge = cards.last().and_then(|c| c.last()).is_some_and(|prev| {
            let size_ok = (prev.size - item.size).abs() <= prev.size.max(1.0) * 0.28;
            let bg_ok = prev.bg == item.bg;
            let line_h = (prev.size * 1.36).max(20.0);
            let dy = item.y - prev.y;
            let y_ok = dy > 2.0 && dy <= line_h * 2.5;
            let x_ok = (item.x - prev.x).abs() <= (prev.size * 10.0).max(220.0);
            size_ok && bg_ok && y_ok && x_ok
        });
        if can_merge {
            cards.last_mut().unwrap().push(item.clone());
        } else {
            cards.push(vec![item.clone()]);
        }
    }
    cards
}

#[inline]
fn spring_entrance(age_s: f32) -> (f32, f32) {
    let t = (age_s / 0.17).clamp(0.0, 1.0);
    let alpha = 1.0 - (1.0 - t).powi(3);
    // Gentle spring overshoot settling cleanly at 1.000 (`PlatterSpring` feel)
    let c1 = 1.45f32;
    let c3 = c1 + 1.0;
    let u = t - 1.0;
    let back = 1.0 + c3 * u * u * u + c1 * u * u;
    let scale = 0.94 + 0.06 * back;
    (alpha, scale)
}

#[inline]
fn stroke_playback_progress(points: &[(f32, f32)], age_s: f32) -> f32 {
    if points.len() <= 1 {
        return 1.0;
    }
    let mut len = 0.0f32;
    for seg in points.windows(2) {
        len += (seg[1].0 - seg[0].0).hypot(seg[1].1 - seg[0].1);
    }
    let dur = (0.14 + len / 2800.0).clamp(0.16, 0.34);
    let t = (age_s / dur).clamp(0.0, 1.0);
    1.0 - (1.0 - t).powf(2.2)
}

fn read_num(cmd: &Value, keys: &[&str]) -> Option<f32> {
    for k in keys {
        if let Some(v) = cmd.get(*k) {
            if let Some(f) = v.as_f64() {
                if f.is_finite() {
                    return Some(f as f32);
                }
            } else if let Some(abs) = v.get("absolute").and_then(|x| x.as_f64()) {
                if abs.is_finite() {
                    return Some(abs as f32);
                }
            }
        }
    }
    None
}

fn parse_rect_bounds(cmd: &Value) -> Option<(f32, f32, f32, f32)> {
    if let (Some(x1), Some(y1), Some(x2), Some(y2)) = (
        read_num(cmd, &["x1", "left"]),
        read_num(cmd, &["y1", "top"]),
        read_num(cmd, &["x2", "right"]),
        read_num(cmd, &["y2", "bottom"]),
    ) {
        return Some((x1.min(x2), y1.min(y2), x1.max(x2), y1.max(y2)));
    }
    if let (Some(x), Some(y), Some(w), Some(h)) = (
        read_num(cmd, &["x"]),
        read_num(cmd, &["y"]),
        read_num(cmd, &["width", "w"]),
        read_num(cmd, &["height", "h"]),
    ) {
        return Some((x, y, x + w, y + h));
    }
    None
}

fn parse_points_array(val: Option<&Value>) -> Vec<(f32, f32)> {
    let Some(arr) = val.and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if let Some(s) = item.as_str() {
            let mut sp = s.split(',');
            if let (Some(xs), Some(ys)) = (sp.next(), sp.next()) {
                if let (Ok(x), Ok(y)) = (xs.trim().parse::<f32>(), ys.trim().parse::<f32>()) {
                    out.push((x, y));
                }
            }
        } else if let Some(pair) = item.as_array() {
            if pair.len() >= 2 {
                if let (Some(x), Some(y)) = (pair[0].as_f64(), pair[1].as_f64()) {
                    out.push((x as f32, y as f32));
                }
            }
        } else if let Some(obj) = item.as_object() {
            let x = obj
                .get("x")
                .and_then(|v| v.as_f64().or_else(|| v.get("absolute").and_then(|a| a.as_f64())));
            let y = obj
                .get("y")
                .and_then(|v| v.as_f64().or_else(|| v.get("absolute").and_then(|a| a.as_f64())));
            if let (Some(x), Some(y)) = (x, y) {
                out.push((x as f32, y as f32));
            }
        }
    }
    out
}

unsafe extern "system" fn overlay_wnd_proc(
    hwnd: win32::HWND,
    msg: win32::UINT,
    wparam: win32::WPARAM,
    lparam: win32::LPARAM,
) -> win32::LRESULT {
    match msg {
        win32::WM_NCHITTEST => win32::HTTRANSPARENT,
        win32::WM_MOUSEACTIVATE => win32::MA_NOACTIVATE,
        _ => win32::DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn run_overlay_loop(ctrl: Arc<OverlayController>) {
    unsafe {
        let hinst = win32::GetModuleHandleW(ptr::null());
        let cls = win32::wide("OpenDiveAnnotationOverlay");
        let wc = win32::WNDCLASSEXW {
            cbSize: std::mem::size_of::<win32::WNDCLASSEXW>() as u32,
            style: 0,
            lpfnWndProc: Some(overlay_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: ptr::null_mut(),
            hCursor: ptr::null_mut(),
            hbrBackground: ptr::null_mut(),
            lpszMenuName: ptr::null(),
            lpszClassName: cls.as_ptr(),
            hIconSm: ptr::null_mut(),
        };
        win32::RegisterClassExW(&wc);

        let scr_w = win32::GetSystemMetrics(win32::SM_CXSCREEN).max(800);
        let scr_h = win32::GetSystemMetrics(win32::SM_CYSCREEN).max(600);
        let title = win32::wide("OpenDive Annotations");
        let hwnd = win32::CreateWindowExW(
            win32::WS_EX_TOPMOST
                | win32::WS_EX_LAYERED
                | win32::WS_EX_TRANSPARENT
                | win32::WS_EX_TOOLWINDOW
                | win32::WS_EX_NOACTIVATE,
            cls.as_ptr(),
            title.as_ptr(),
            win32::WS_POPUP,
            0,
            0,
            scr_w,
            scr_h,
            ptr::null_mut(),
            ptr::null_mut(),
            hinst,
            ptr::null_mut(),
        );
        if hwnd.is_null() {
            return;
        }
        OVERLAY_HWND_RAW.store(hwnd as isize, Ordering::Release);

        let mut visible = false;
        let mut last_affinity = true;
        let mut last_rev = u64::MAX;
        let mut d2d: Option<D2dSurface> = None;

        loop {
            let mut msg = win32::MSG::default();
            while peek_msg(&mut msg) {
                win32::TranslateMessage(&msg);
                win32::DispatchMessageW(&msg);
            }

            let snapshot = {
                let mut s = ctrl.scene.lock().unwrap();
                s.ripples
                    .retain(|r| r.started.elapsed() < Duration::from_millis(320));
                if let Some((_, _, ts)) = s.cursor_pos {
                    if ts.elapsed() > Duration::from_secs(3) {
                        s.cursor_pos = None;
                        s.revision = s.revision.wrapping_add(1);
                    }
                }
                if s.selection_poly
                    .as_ref()
                    .is_some_and(|(_, ts)| ts.elapsed() >= Duration::from_millis(1600))
                {
                    s.selection_poly = None;
                    s.revision = s.revision.wrapping_add(1);
                }
                let animating = !s.ripples.is_empty()
                    || s.confirm_ring.is_some()
                    || s.has_active_selection_visual()
                    || s.has_active_primitive_animation();
                let empty = !s.enabled || s.is_empty();
                let need_draw = !empty && (animating || s.revision != last_rev);
                let in_cap = s.in_capture;
                let rev = s.revision;
                if need_draw {
                    let now = Instant::now();
                    let timed: Vec<(DrawPrimitive, f32)> = s
                        .primitives
                        .iter()
                        .enumerate()
                        .map(|(i, p)| {
                            let age = s
                                .primitive_times
                                .get(i)
                                .map(|t| now.saturating_duration_since(*t).as_secs_f32())
                                .unwrap_or(1.0);
                            (p.clone(), age)
                        })
                        .collect();
                    Some((
                        empty,
                        in_cap,
                        rev,
                        animating,
                        timed,
                        s.selection_poly.clone(),
                        if s.has_rotated_cursor() {
                            s.cursor_pos.map(|(x, y, _)| (x, y, s.cursor_angle_deg))
                        } else {
                            None
                        },
                        s.confirm_ring.clone(),
                        s.ripples.clone(),
                    ))
                } else {
                    Some((
                        empty,
                        in_cap,
                        rev,
                        animating,
                        Vec::new(),
                        None,
                        None,
                        None,
                        Vec::new(),
                    ))
                }
            };

            let mut frame_animating = false;
            if let Some((empty, in_cap, rev, animating, timed, sel_poly, rot_cursor, ring, ripples)) =
                snapshot
            {
                frame_animating = animating;
                if in_cap != last_affinity {
                    last_affinity = in_cap;
                    let aff = if in_cap {
                        win32::WDA_NONE
                    } else {
                        win32::WDA_EXCLUDEFROMCAPTURE
                    };
                    win32::SetWindowDisplayAffinity(hwnd, aff);
                }
                if empty {
                    if visible {
                        win32::ShowWindow(hwnd, win32::SW_HIDE);
                        visible = false;
                        // Release 4K DIB memory when overlay is completely empty
                        d2d = None;
                    }
                    last_rev = rev;
                    std::thread::sleep(Duration::from_millis(55));
                    continue;
                }

                if !timed.is_empty()
                    || sel_poly.is_some()
                    || rot_cursor.is_some()
                    || ring.is_some()
                    || !ripples.is_empty()
                {
                    if d2d.is_none() {
                        d2d = D2dSurface::new(scr_w, scr_h).ok();
                    }
                    if let Some(ref mut surf) = d2d {
                        if render_overlay_scene_d2d(
                            surf,
                            &timed,
                            sel_poly.as_ref(),
                            rot_cursor,
                            ring.as_ref(),
                            &ripples,
                        )
                        .is_ok()
                        {
                            if !visible {
                                win32::ShowWindow(hwnd, win32::SW_SHOWNOACTIVATE);
                                visible = true;
                            }
                            surf.present_to_layered(hwnd, 0, 0);
                        }
                    }
                    last_rev = rev;
                }
            }
            std::thread::sleep(Duration::from_millis(if frame_animating { 16 } else { 40 }));
        }
    }
}

fn render_overlay_scene_d2d(
    d2d: &mut D2dSurface,
    timed: &[(DrawPrimitive, f32)],
    sel_poly: Option<&(Vec<(f32, f32)>, Instant)>,
    rot_cursor: Option<(f32, f32, f32)>,
    ring: Option<&ConfirmTargetRing>,
    ripples: &[ClickRipple],
) -> Result<(), String> {
    let w = d2d.width() as f32;
    let h = d2d.height() as f32;
    d2d.begin_draw()?;

    // Pass 1: Background highlighters, frosted platters, and vector highlight shapes
    for (p, age_s) in timed {
        if matches!(
            p,
            DrawPrimitive::BgPolyline { .. }
                | DrawPrimitive::Platter { .. }
                | DrawPrimitive::Rect { .. }
                | DrawPrimitive::Circle { .. }
                | DrawPrimitive::Arc { .. }
        ) {
            render_non_label_primitive_d2d(d2d, p, *age_s);
        }
    }

    // Pass 2: Foreground freehand pen..pen7 smooth Catmull-Rom Bezier strokes
    for (p, age_s) in timed {
        if matches!(p, DrawPrimitive::Polyline { .. }) {
            render_non_label_primitive_d2d(d2d, p, *age_s);
        }
    }

    // Pass 3: Official `RasterInkLabelWindows` grouped labels (left-anchored, authentic `bg on/off`)
    let mut labels: Vec<LabelCardItem<'_>> = Vec::new();
    let mut label_ages: Vec<f32> = Vec::new();
    for (p, age_s) in timed {
        if let DrawPrimitive::Label {
            x,
            y,
            text,
            color,
            size,
            emphasized,
            bg,
            ..
        } = p
        {
            labels.push(LabelCardItem {
                x: *x,
                y: *y,
                text: text.as_str(),
                color: *color,
                size: *size,
                emphasized: *emphasized,
                bg: *bg,
            });
            label_ages.push(*age_s);
        }
    }
    let mut cursor_idx = 0usize;
    for card in group_labels_into_cards(&labels) {
        let card_age = label_ages
            .get(cursor_idx)
            .copied()
            .unwrap_or(1.0);
        cursor_idx += card.len();
        render_label_card_d2d(d2d, w, h, &card, card_age);
    }

    // Pass 4: Selection lasso outline (smooth Direct2D stroke fading gently over 1.6s)
    if let Some((ref poly, ts)) = sel_poly {
        let fade = (1.0 - ts.elapsed().as_secs_f32() / 1.6).clamp(0.0, 1.0);
        d2d.draw_smooth_ink_stroke(poly, ColorF::rgba(146, 199, 249, 0.85 * fade), 2.2, 1.0);
    }

    // Pass 5: Official Skydive rotated cursor cue (`CURSOR_PATH`, only when `angle != 0`)
    if let Some((cx, cy, deg)) = rot_cursor {
        d2d.draw_official_cursor_cue(cx, cy, 28.0, deg);
    }

    // Pass 6: Delicate expanding click ripples
    for rip in ripples {
        let t = (rip.started.elapsed().as_secs_f32() / 0.30).clamp(0.0, 1.0);
        let ease = 1.0 - (1.0 - t).powi(3);
        let radius = 6.0 + ease * 24.0;
        let alpha = (1.0 - t) * (1.0 - t) * 0.78;
        d2d.draw_circle(
            rip.screen_x,
            rip.screen_y,
            radius,
            ColorF::rgba(rip.color.0, rip.color.1, rip.color.2, alpha),
            2.0,
        );
        d2d.fill_circle(
            rip.screen_x,
            rip.screen_y,
            3.0 * (1.0 - ease),
            ColorF::rgba(rip.color.0, rip.color.1, rip.color.2, alpha),
        );
    }

    // Pass 7: Official `ClickPausePillWindows` Confirm Target Reticle
    if let Some(cr) = ring {
        let elapsed = cr.started.elapsed().as_secs_f32();
        let frac = if cr.duration_ms > 0 {
            (1.0 - (elapsed * 1000.0 / cr.duration_ms as f32)).clamp(0.0, 1.0)
        } else {
            1.0
        };
        let pulse = 0.5 + 0.5 * (elapsed * 5.2).sin();
        let ring_col = if cr.critical {
            (255, 132, 135) // NoticePill SafetyBlocked #FF8487
        } else {
            (146, 199, 249) // ComposerActionFill #92C7F9
        };
        d2d.fill_circle(
            cr.screen_x,
            cr.screen_y,
            30.0 + pulse * 5.0,
            ColorF::rgba(ring_col.0, ring_col.1, ring_col.2, 0.12),
        );
        d2d.draw_circle(
            cr.screen_x,
            cr.screen_y,
            23.0,
            ColorF::rgba(44, 44, 46, 0.65),
            3.0,
        );
        d2d.draw_arc(
            cr.screen_x,
            cr.screen_y,
            23.0,
            -std::f32::consts::FRAC_PI_2,
            std::f32::consts::TAU * frac,
            ColorF::rgba(ring_col.0, ring_col.1, ring_col.2, 0.96),
            3.0,
        );
        d2d.fill_circle(
            cr.screen_x,
            cr.screen_y,
            3.6,
            ColorF::rgba(ring_col.0, ring_col.1, ring_col.2, 1.0),
        );

        if !cr.label.trim().is_empty() {
            let m = d2d.measure_text(&cr.label, 13.0, 500, 320.0, 28.0, false);
            let bw = (m.width + 24.0).clamp(72.0, 344.0);
            let bh = 28.0;
            let bx = (cr.screen_x - bw * 0.5).clamp(16.0, (w - bw - 16.0).max(16.0));
            let by = if cr.screen_y + 36.0 + bh < h - 16.0 {
                cr.screen_y + 36.0
            } else {
                (cr.screen_y - 36.0 - bh).max(16.0)
            };
            d2d.draw_soft_shadow_rounded_rect(bx, by, bw, bh, 14.0, 3.0, 8.0, (0, 0, 0), 0.30);
            d2d.fill_rounded_rect(bx, by, bw, bh, 14.0, ColorF::rgba(44, 44, 46, 0.92));
            d2d.draw_rounded_rect(
                bx + 0.5,
                by + 0.5,
                bw - 1.0,
                bh - 1.0,
                13.5,
                ColorF::rgba(255, 255, 255, 0.12),
                1.0,
            );
            d2d.draw_text(
                &cr.label,
                bx + 10.0,
                by,
                bw - 20.0,
                bh,
                13.0,
                500,
                ColorF::rgba(245, 245, 247, 0.96),
                TextAlign::Center,
                ParagraphAlign::Center,
                false,
                true,
            );
        }
    }

    d2d.end_draw()
}

fn render_non_label_primitive_d2d(d2d: &D2dSurface, prim: &DrawPrimitive, age_s: f32) {
    let (enter_a, enter_s) = spring_entrance(age_s);
    match prim {
        DrawPrimitive::BgPolyline {
            points,
            stroke,
            width,
            ..
        } => {
            let prog = stroke_playback_progress(points, age_s);
            d2d.draw_smooth_ink_stroke(
                points,
                ColorF::rgba(stroke.0, stroke.1, stroke.2, stroke.3.min(0.38)),
                *width,
                prog,
            );
        }
        DrawPrimitive::Polyline {
            points,
            stroke,
            width,
            ..
        } => {
            let prog = stroke_playback_progress(points, age_s);
            // Soft subtle drop shadow under foreground ink for crisp contrast over any desktop
            let shadow_pts: Vec<(f32, f32)> =
                points.iter().map(|&(x, y)| (x, y + 1.4)).collect();
            d2d.draw_smooth_ink_stroke(
                &shadow_pts,
                ColorF::rgba(0, 0, 0, 0.22 * stroke.3),
                *width + 1.4,
                prog,
            );
            d2d.draw_smooth_ink_stroke(
                points,
                ColorF::rgba(stroke.0, stroke.1, stroke.2, stroke.3),
                *width,
                prog,
            );
        }
        DrawPrimitive::Rect {
            x1,
            y1,
            x2,
            y2,
            fill,
            stroke,
            width,
            radius,
            ..
        } => {
            let cx = (x1 + x2) * 0.5;
            let cy = (y1 + y2) * 0.5;
            let pw = (x2 - x1).abs().max(2.0) * enter_s;
            let ph = (y2 - y1).abs().max(2.0) * enter_s;
            let rx = cx - pw * 0.5;
            let ry = cy - ph * 0.5;
            if let Some((r, g, b, a)) = fill {
                d2d.fill_rounded_rect(rx, ry, pw, ph, *radius, ColorF::rgba(*r, *g, *b, a * enter_a));
            }
            if let Some((r, g, b, a)) = stroke {
                // Soft subtle outer glow + crisp rounded vector border
                d2d.draw_rounded_rect(
                    rx,
                    ry,
                    pw,
                    ph,
                    *radius,
                    ColorF::rgba(*r, *g, *b, a * enter_a * 0.16),
                    *width + 4.0,
                );
                d2d.draw_rounded_rect(
                    rx,
                    ry,
                    pw,
                    ph,
                    *radius,
                    ColorF::rgba(*r, *g, *b, a * enter_a),
                    *width,
                );
            }
        }
        DrawPrimitive::Platter {
            x1,
            y1,
            x2,
            y2,
            tint,
            radius,
            ..
        } => {
            let cx = (x1 + x2) * 0.5;
            let cy = (y1 + y2) * 0.5;
            let pw = (x2 - x1).abs().max(4.0) * enter_s;
            let ph = (y2 - y1).abs().max(4.0) * enter_s;
            let rx = cx - pw * 0.5;
            let ry = cy - ph * 0.5;
            let luma = 0.2126 * (tint.0 as f32 / 255.0)
                + 0.7152 * (tint.1 as f32 / 255.0)
                + 0.0722 * (tint.2 as f32 / 255.0);
            let is_light = luma > 0.62;
            let top_col = if is_light {
                (tint.0, tint.1, tint.2)
            } else {
                (tint.0.max(42), tint.1.max(42), tint.2.max(44))
            };
            let bot_col = (
                top_col.0.saturating_sub(6),
                top_col.1.saturating_sub(6),
                top_col.2.saturating_sub(6),
            );
            d2d.draw_soft_shadow_rounded_rect(
                rx,
                ry,
                pw,
                ph,
                *radius,
                4.0,
                11.0,
                (0, 0, 0),
                if is_light { 0.16 } else { 0.30 } * enter_a,
            );
            d2d.fill_rounded_rect_linear_gradient(
                rx,
                ry,
                pw,
                ph,
                *radius,
                Point2F { x: 0.0, y: ry },
                Point2F { x: 0.0, y: ry + ph },
                &[
                    GradientStop {
                        position: 0.0,
                        color: ColorF::rgba(top_col.0, top_col.1, top_col.2, tint.3 * enter_a),
                    },
                    GradientStop {
                        position: 1.0,
                        color: ColorF::rgba(bot_col.0, bot_col.1, bot_col.2, tint.3 * enter_a),
                    },
                ],
            );
            d2d.draw_rounded_rect(
                rx + 0.5,
                ry + 0.5,
                pw - 1.0,
                ph - 1.0,
                (*radius - 0.5).max(0.0),
                if is_light {
                    ColorF::rgba(0, 0, 0, 0.09 * enter_a)
                } else {
                    ColorF::rgba(255, 255, 255, 0.10 * enter_a)
                },
                1.0,
            );
        }
        DrawPrimitive::Circle {
            cx,
            cy,
            r,
            fill,
            stroke,
            width,
            ..
        } => {
            let rr = (*r * enter_s).max(1.5);
            if let Some((cr, cg, cb, a)) = fill {
                d2d.fill_circle(*cx, *cy, rr, ColorF::rgba(*cr, *cg, *cb, a * enter_a));
            }
            if let Some((cr, cg, cb, a)) = stroke {
                d2d.draw_circle(
                    *cx,
                    *cy,
                    rr,
                    ColorF::rgba(*cr, *cg, *cb, a * enter_a * 0.16),
                    *width + 4.0,
                );
                d2d.draw_circle(*cx, *cy, rr, ColorF::rgba(*cr, *cg, *cb, a * enter_a), *width);
            }
        }
        DrawPrimitive::Arc {
            cx,
            cy,
            r,
            start_deg,
            end_deg,
            stroke,
            width,
            ..
        } => {
            let rr = (*r * enter_s).max(1.5);
            let s0 = start_deg.to_radians();
            let sweep = (end_deg - start_deg).to_radians();
            d2d.draw_arc(
                *cx,
                *cy,
                rr,
                s0,
                sweep,
                ColorF::rgba(stroke.0, stroke.1, stroke.2, stroke.3 * enter_a),
                *width,
            );
        }
        DrawPrimitive::Label { .. } => {}
    }
}

/// Official `RasterInkLabelWindows` card renderer:
/// - Left-anchored at `(first.x, first.y)` matching official Skydive & model `eraser` sweeps
/// - When `bg off`: pure crisp DirectWrite typography with subtle legibility shadow (NO unwanted box!)
/// - When `bg on [COLOR]`: sleek tight-padded flat-matte neutral pill (`#1C1C1E` / `#FCFCFC`), zero neon border!
fn render_label_card_d2d(
    d2d: &D2dSurface,
    screen_w: f32,
    screen_h: f32,
    card: &[LabelCardItem<'_>],
    age_s: f32,
) {
    let Some(first) = card.first() else {
        return;
    };
    let (enter_a, _enter_s) = spring_entrance(age_s);
    let size = first.size;
    let weight = if first.emphasized { 600u32 } else { 500u32 };
    let max_text_w = (screen_w * 0.42).clamp(280.0, (screen_w - 64.0).max(280.0));
    let has_bg = first.bg.is_some();
    let pad_x = if has_bg { (size * 0.54).clamp(11.0, 18.0) } else { 0.0 };
    let pad_y = if has_bg { (size * 0.34).clamp(6.0, 12.0) } else { 0.0 };
    let line_gap = (size * 0.22).clamp(4.0, 10.0);

    let mut measured: Vec<(&LabelCardItem<'_>, f32, f32, bool)> = Vec::with_capacity(card.len());
    let mut content_w = 24.0f32;
    let mut total_text_h = 0.0f32;

    for (idx, item) in card.iter().enumerate() {
        let single = d2d.measure_text(item.text, size, weight, max_text_w * 2.0, size * 2.0, false);
        let (lw, lh, wrapped) = if single.width > max_text_w {
            let wm = d2d.measure_text(item.text, size, weight, max_text_w, screen_h * 0.4, true);
            (
                wm.width.clamp(24.0, max_text_w),
                wm.height.max(size * 1.3),
                true,
            )
        } else {
            (single.width.max(18.0), single.height.max(size * 1.25), false)
        };
        content_w = content_w.max(lw);
        if idx > 0 {
            total_text_h += line_gap;
        }
        total_text_h += lh;
        measured.push((item, lw, lh, wrapped));
    }

    let bw = content_w + pad_x * 2.0;
    let bh = total_text_h + pad_y * 2.0;
    // Left-anchored at `first.x` (matches official `text1 X,Y:TEXT` and `eraser` sweeps), clamped to viewport
    let bx = (first.x - pad_x).clamp(20.0, (screen_w - bw - 20.0).max(20.0));
    let by = if card.len() == 1 {
        (first.y - bh * 0.5).clamp(20.0, (screen_h - bh - 20.0).max(20.0))
    } else {
        (first.y - pad_y - size * 0.55).clamp(20.0, (screen_h - bh - 20.0).max(20.0))
    };

    if let Some((br, bg_g, bb, ba)) = first.bg {
        let radius = (size * 0.42).clamp(8.0, 14.0).min(bh * 0.45);
        let bg_luma = 0.2126 * (br as f32 / 255.0)
            + 0.7152 * (bg_g as f32 / 255.0)
            + 0.0722 * (bb as f32 / 255.0);
        let is_light_bg = bg_luma > 0.60;
        // Soft neutral elevation shadow + clean flat-matte pill (`ComposerMaterial` aesthetic)
        d2d.draw_soft_shadow_rounded_rect(
            bx,
            by,
            bw,
            bh,
            radius,
            3.0,
            9.0,
            (0, 0, 0),
            if is_light_bg { 0.16 } else { 0.28 } * enter_a,
        );
        d2d.fill_rounded_rect(
            bx,
            by,
            bw,
            bh,
            radius,
            ColorF::rgba(br, bg_g, bb, ba.clamp(0.84, 0.94) * enter_a),
        );
        d2d.draw_rounded_rect(
            bx + 0.5,
            by + 0.5,
            bw - 1.0,
            bh - 1.0,
            (radius - 0.5).max(0.0),
            if is_light_bg {
                ColorF::rgba(0, 0, 0, 0.08 * enter_a)
            } else {
                ColorF::rgba(255, 255, 255, 0.09 * enter_a)
            },
            1.0,
        );
    }

    let mut cur_y = by + pad_y;
    for (item, _lw, lh, wrapped) in measured {
        let tx = bx + pad_x;
        let tw = content_w + 4.0;
        let th = lh + 4.0;
        if !has_bg {
            // Soft radial legibility halo + gentle vertical shadow when floating directly over desktop (`bg off`)
            let text_luma = 0.2126 * (item.color.0 as f32 / 255.0)
                + 0.7152 * (item.color.1 as f32 / 255.0)
                + 0.0722 * (item.color.2 as f32 / 255.0);
            let (sh_rgb, soft_a, drop_a) = if text_luma < 0.28 {
                ((255, 255, 255), 0.42, 0.72)
            } else {
                ((12, 14, 18), 0.34, 0.68)
            };
            for &(ox, oy, a) in &[
                (-0.8f32, 0.0f32, soft_a),
                (0.8, 0.0, soft_a),
                (0.0, -0.8, soft_a),
                (0.0, 1.5, drop_a),
            ] {
                d2d.draw_text(
                    item.text,
                    tx + ox,
                    cur_y + oy,
                    tw,
                    th,
                    size,
                    weight,
                    ColorF::rgba(sh_rgb.0, sh_rgb.1, sh_rgb.2, a * enter_a),
                    TextAlign::Leading,
                    ParagraphAlign::Near,
                    wrapped,
                    false,
                );
            }
        }
        d2d.draw_text(
            item.text,
            tx,
            cur_y,
            tw,
            th,
            size,
            weight,
            ColorF::rgba(item.color.0, item.color.1, item.color.2, item.color.3 * enter_a),
            TextAlign::Leading,
            ParagraphAlign::Near,
            wrapped,
            false,
        );
        cur_y += lh + line_gap;
    }
}

/// Renders a standalone 1280×720 showcase PNG of all official Skydive annotation primitives
/// (`bg on/off` `text1`, smooth Catmull-Rom `pen` strokes, `bg` highlighter, `box`, `platter`,
/// rotated `CUACursor`, and `ClickPausePill` confirm reticle) for visual inspection.
pub fn save_overlay_preview_png(path: &str, theme: &str) -> Result<(), String> {
    let w = 1280i32;
    let h = 720i32;
    let mut surf = D2dSurface::new(w, h)?;
    let ctrl = OverlayController::new();

    // 1. Background soft highlighter + frosted platter
    ctrl.apply_command_to_scene(
        &json!({"type":"computer.ink","tool":"bg","gesture":"move","points":["110,175"]}),
        None, w, h, 0, 0, w, h,
    );
    ctrl.apply_command_to_scene(
        &json!({"type":"computer.ink","tool":"bg","gesture":"down","color":"yellow","size":28,"points":[]}),
        None, w, h, 0, 0, w, h,
    );
    ctrl.apply_command_to_scene(
        &json!({"type":"computer.ink","tool":"bg","gesture":"move","points":["260,170","430,178"]}),
        None, w, h, 0, 0, w, h,
    );
    ctrl.apply_command_to_scene(
        &json!({"type":"computer.ink","tool":"bg","gesture":"up","points":[]}),
        None, w, h, 0, 0, w, h,
    );
    ctrl.apply_command_to_scene(
        &json!({"type":"platter","x1":84,"y1":245,"x2":510,"y2":370,"tint":"#2C2C2EE6","radius":16}),
        Some("p_1"), w, h, 0, 0, w, h,
    );
    // 2. Highlight box + smooth Catmull-Rom pen circle & underline
    ctrl.apply_command_to_scene(
        &json!({"type":"box","x1":660,"y1":115,"x2":1080,"y2":245,"color":"blue","width":3.0,"radius":12.0}),
        Some("b_1"), w, h, 0, 0, w, h,
    );
    ctrl.apply_command_to_scene(
        &json!({"type":"computer.ink","tool":"pen","color":"orange","size":5.0,"points":["710,335","760,310","840,308","915,328","925,365","875,392","775,395","712,370","710,335"]}),
        Some("pen_1"), w, h, 0, 0, w, h,
    );
    // 3. `bg on black` sleek multi-line `text1` card (left-anchored)
    ctrl.apply_command_to_scene(
        &json!({"type":"computer.ink","tool":"bg","gesture":"on","color":"black","points":[]}),
        None, w, h, 0, 0, w, h,
    );
    ctrl.apply_command_to_scene(
        &json!({"type":"computer.ink","tool":"text1","color":"white","size":22.0,"points":["110,515"],"text":"你好，我在听。正在检查 task.md 的内容"}),
        Some("t_1"), w, h, 0, 0, w, h,
    );
    ctrl.apply_command_to_scene(
        &json!({"type":"computer.ink","tool":"text1","color":"white","size":22.0,"points":["110,547"],"text":"已完成重命名，下一步需要我继续整理吗？"}),
        Some("t_2"), w, h, 0, 0, w, h,
    );
    ctrl.apply_command_to_scene(
        &json!({"type":"computer.ink","tool":"bg","gesture":"off","points":[]}),
        None, w, h, 0, 0, w, h,
    );
    // 4. `bg off` pure floating text1 (NO dark box!)
    ctrl.apply_command_to_scene(
        &json!({"type":"computer.ink","tool":"text1","color":"white","size":22.0,"points":["115,174"],"text":"无底框浮动标注 (bg off · DirectWrite 抗锯齿)"}),
        Some("t_3"), w, h, 0, 0, w, h,
    );
    ctrl.apply_command_to_scene(
        &json!({"type":"computer.ink","tool":"text1","color":"white","size":20.0,"points":["108,298"],"text":"Platter 磨砂背板 · 支持平滑圆角与柔和投影"}),
        Some("t_4"), w, h, 0, 0, w, h,
    );

    let timed: Vec<(DrawPrimitive, f32)> = ctrl
        .scene
        .lock()
        .unwrap()
        .primitives
        .iter()
        .cloned()
        .map(|p| (p, 1.0))
        .collect();
    let ring = ConfirmTargetRing {
        screen_x: 870.0,
        screen_y: 525.0,
        label: "确认点击「保存并重命名」".to_string(),
        started: Instant::now() - Duration::from_millis(800),
        duration_ms: 3000,
        critical: false,
    };
    render_overlay_scene_d2d(
        &mut surf,
        &timed,
        None,
        Some((995.0, 355.0, 15.0)),
        Some(&ring),
        &[],
    )?;
    let bg = if theme == "light" {
        (242, 244, 248)
    } else {
        (28, 32, 38)
    };
    crate::media::capture::save_bgra_composited_png(path, surf.pixels(), w as usize, h as usize, bg)
}

fn peek_msg(msg: &mut win32::MSG) -> bool {
    #[link(name = "user32")]
    extern "system" {
        fn PeekMessageW(
            lpMsg: *mut win32::MSG,
            hWnd: win32::HWND,
            wMsgFilterMin: win32::UINT,
            wMsgFilterMax: win32::UINT,
            wRemoveMsg: win32::UINT,
        ) -> win32::BOOL;
    }
    unsafe { PeekMessageW(msg, ptr::null_mut(), 0, 0, 1) != 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bg_on_off_sets_label_background_not_fullscreen() {
        let ctrl = OverlayController::new();
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"bg","gesture":"on","color":"black","points":[]}),
            None,
            1280,
            720,
            0,
            0,
            1280,
            720,
        );
        {
            let s = ctrl.scene.lock().unwrap();
            assert!(s.label_bg.is_some());
            assert!(s.is_empty()); // No full-screen flash before any visible label/stroke
        }
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"text1","color":"white","size":20.0,"points":["400,500"],"text":"Line 1"}),
            Some("cmd_1"),
            1280,
            720,
            0,
            0,
            1280,
            720,
        );
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"bg","gesture":"off","points":[]}),
            None,
            1280,
            720,
            0,
            0,
            1280,
            720,
        );
        let s = ctrl.scene.lock().unwrap();
        assert!(s.label_bg.is_none());
        assert_eq!(s.primitives.len(), 1);
        match &s.primitives[0] {
            DrawPrimitive::Label { bg, text, .. } => {
                assert!(bg.is_some());
                assert_eq!(text, "Line 1");
            }
            other => panic!("expected label, got {:?}", other),
        }
    }

    #[test]
    fn bg_highlighter_move_down_up_draws_bg_polyline() {
        let ctrl = OverlayController::new();
        for cmd in [
            json!({"type":"computer.ink","tool":"bg","gesture":"move","points":["100,200"]}),
            json!({"type":"computer.ink","tool":"bg","gesture":"down","color":"yellow","size":30,"points":[]}),
            json!({"type":"computer.ink","tool":"bg","gesture":"move","points":["250,200"]}),
            json!({"type":"computer.ink","tool":"bg","gesture":"up","points":[]}),
        ] {
            ctrl.apply_command_to_scene(&cmd, None, 1280, 720, 0, 0, 1280, 720);
        }
        let s = ctrl.scene.lock().unwrap();
        assert!(s.bg_pen_down.is_none());
        assert!(s
            .primitives
            .iter()
            .any(|p| matches!(p, DrawPrimitive::BgPolyline { .. })));
    }

    #[test]
    fn spatial_eraser_only_removes_touched_label_and_splits_stroke() {
        let ctrl = OverlayController::new();
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"text1","color":"white","size":20.0,"points":["300,200"],"text":"Keep me"}),
            Some("c1"),
            1280,
            720,
            0,
            0,
            1280,
            720,
        );
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"text1","color":"white","size":20.0,"points":["300,560"],"text":"Erase me"}),
            Some("c2"),
            1280,
            720,
            0,
            0,
            1280,
            720,
        );
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"eraser","size":60.0,"points":["260,560","340,560"]}),
            None,
            1280,
            720,
            0,
            0,
            1280,
            720,
        );
        let s = ctrl.scene.lock().unwrap();
        assert_eq!(s.primitives.len(), 1);
        match &s.primitives[0] {
            DrawPrimitive::Label { text, .. } => assert_eq!(text, "Keep me"),
            other => panic!("unexpected {:?}", other),
        }
        drop(s);

        // Erasing the middle of a multi-point stroke splits it into two surviving pieces
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"pen","color":"cyan","size":6.0,"points":["100,400","200,400","300,400","400,400","500,400"]}),
            Some("stroke_1"),
            1280,
            720,
            0,
            0,
            1280,
            720,
        );
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"eraser","size":40.0,"points":["300,380","300,420"]}),
            None,
            1280,
            720,
            0,
            0,
            1280,
            720,
        );
        let s = ctrl.scene.lock().unwrap();
        let poly_count = s
            .primitives
            .iter()
            .filter(|p| matches!(p, DrawPrimitive::Polyline { .. }))
            .count();
        assert_eq!(poly_count, 2);
    }

    #[test]
    fn preview_and_ready_with_same_command_id_do_not_duplicate_label() {
        let ctrl = OverlayController::new();
        let cmd = json!({"type":"computer.ink","tool":"text1","color":"white","size":20.0,"points":["640,360"],"text":"Hello"});
        ctrl.apply_command_to_scene(&cmd, Some("cmd_42"), 1280, 720, 0, 0, 1280, 720);
        ctrl.apply_command_to_scene(&cmd, Some("cmd_42"), 1280, 720, 0, 0, 1280, 720);
        ctrl.apply_command_to_scene(&cmd, None, 1280, 720, 0, 0, 1280, 720);
        let s = ctrl.scene.lock().unwrap();
        assert_eq!(s.primitives.len(), 1);
    }

    #[test]
    fn selection_copy_paste_and_cut_transform_primitives() {
        let ctrl = OverlayController::new();
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"pen","color":"blue","size":6.0,"points":["760,350","790,350","800,340"]}),
            None,
            1280,
            720,
            0,
            0,
            1280,
            720,
        );
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"selection","points":["748,330","815,330","815,390","748,390","748,330"]}),
            None,
            1280,
            720,
            0,
            0,
            1280,
            720,
        );
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"selection","gesture":"copy","points":[]}),
            None,
            1280,
            720,
            0,
            0,
            1280,
            720,
        );
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"selection","gesture":"paste","points":["850,350"]}),
            None,
            1280,
            720,
            0,
            0,
            1280,
            720,
        );
        assert_eq!(ctrl.scene.lock().unwrap().primitives.len(), 2);
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"selection","gesture":"cut","points":[]}),
            None,
            1280,
            720,
            0,
            0,
            1280,
            720,
        );
        assert_eq!(ctrl.scene.lock().unwrap().primitives.len(), 1);
    }

    #[test]
    fn consecutive_labels_group_into_single_card() {
        let items = vec![
            LabelCardItem {
                x: 490.0,
                y: 575.0,
                text: "第一行",
                color: (255, 255, 255, 0.96),
                size: 24.0,
                emphasized: false,
                bg: Some((18, 22, 28, 0.90)),
            },
            LabelCardItem {
                x: 490.0,
                y: 605.0,
                text: "第二行",
                color: (255, 255, 255, 0.96),
                size: 24.0,
                emphasized: false,
                bg: Some((18, 22, 28, 0.90)),
            },
            LabelCardItem {
                x: 900.0,
                y: 120.0,
                text: "远处单独标签",
                color: (255, 255, 255, 0.96),
                size: 24.0,
                emphasized: false,
                bg: Some((18, 22, 28, 0.90)),
            },
        ];
        let cards = group_labels_into_cards(&items);
        assert_eq!(cards.len(), 2);
        assert_eq!(cards[0].len(), 2);
        assert_eq!(cards[1].len(), 1);
    }
}
