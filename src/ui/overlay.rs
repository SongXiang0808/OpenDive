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
static OVERLAY_FORCE_PASSTHROUGH: AtomicBool = AtomicBool::new(false);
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
        arrowhead: bool,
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
        /// Average RGB + relative luminance sampled from the desktop region underneath this label.
        sampled_bg: Option<(u8, u8, u8, f32)>,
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
                arrowhead,
                ..
            } => Self::Polyline {
                id: None,
                points: points.iter().map(|&(x, y)| (x + dx, y + dy)).collect(),
                stroke: *stroke,
                width: *width,
                arrowhead: *arrowhead,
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
                sampled_bg,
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
                sampled_bg: *sampled_bg,
            },
        }
    }

    fn translate_in_place(&mut self, dx: f32, dy: f32) {
        match self {
            Self::BgPolyline { points, .. } | Self::Polyline { points, .. } => {
                for p in points.iter_mut() {
                    p.0 += dx;
                    p.1 += dy;
                }
            }
            Self::Rect { x1, y1, x2, y2, .. } | Self::Platter { x1, y1, x2, y2, .. } => {
                *x1 += dx;
                *y1 += dy;
                *x2 += dx;
                *y2 += dy;
            }
            Self::Circle { cx, cy, .. } | Self::Arc { cx, cy, .. } => {
                *cx += dx;
                *cy += dy;
            }
            Self::Label { x, y, .. } => {
                *x += dx;
                *y += dy;
            }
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

#[derive(Clone, Debug)]
struct HitTarget {
    key_uid: u64,
    uids: Vec<u64>,
    rect: (f32, f32, f32, f32),
    close_cx: f32,
    close_cy: f32,
    close_r: f32,
    is_light_chrome: bool,
    is_label_card: bool,
    has_explicit_bg: bool,
    /// Giant screen-spanning backdrop frame (`>= 65%` of screen area): Tier 2 read-only for AI.
    is_backdrop: bool,
}

/// Tiered AI self-interaction classification for screen points over `OpenDiveOverlay`.
///
/// - **Tier 0 (`ProtectedChrome`)**: Floating pill, edit box, review modal, native popups — handled
///   upstream by `ui::is_point_in_protected_ui` / `is_own_hwnd`, always strictly self-locked.
/// - **Tier 1 (`DraggableBody` / `CloseButton`)**: Label cards, pen/highlighter strokes, platters,
///   shape borders, compact shapes/groups, and visible `×` dismiss buttons — AI may drag them with
///   the left button or click `×` to close, while ordinary clicks/right-clicks/scrolls still pass
///   through to the real desktop app underneath.
/// - **Tier 2 (`Passthrough`)**: Giant backdrop frames (`>= 65%` screen area), hollow interior of
///   large unhovered frames (`> 240px`), confirm target rings, click ripples, and empty space —
///   never hijacks AI drags or clicks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayAiTarget {
    Passthrough,
    DraggableBody(u64),
    CloseButton(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OverlayHitResult {
    None,
    Body(u64),
    Close(u64),
}

#[derive(Clone, Debug)]
struct OverlayDragState {
    key_uid: u64,
    uids: Vec<u64>,
    is_label_card: bool,
    has_explicit_bg: bool,
    last_x: i32,
    last_y: i32,
    moved_dist: f32,
}

#[derive(Clone, Debug)]
struct CuaCursorState {
    screen_x: f32,
    screen_y: f32,
    tilt_deg: f32,
    last_updated: Instant,
    last_click_at: Option<Instant>,
    pressing: bool,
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
    /// Bounding box of the current `selection` (lasso + matched primitives) for 2-step move detection.
    selection_bbox: Option<(f32, f32, f32, f32)>,
    selected_indices: Vec<usize>,
    clipboard: (Vec<DrawPrimitive>, (f32, f32)),
    primitives: Vec<DrawPrimitive>,
    primitive_times: Vec<Instant>,
    primitive_uids: Vec<u64>,
    next_uid: u64,
    /// Interactive hover / selection / drag / close hitboxes computed on each render pass.
    hit_targets: Vec<HitTarget>,
    hovered_uid: Option<u64>,
    hovered_close: bool,
    selected_uid: Option<u64>,
    drag_state: Option<OverlayDragState>,
    tracking_leave: bool,
    confirm_ring: Option<ConfirmTargetRing>,
    ripples: Vec<ClickRipple>,
    cursor_angle_deg: f32,
    cua_cursor_live: bool,
    cua_cursor: Option<CuaCursorState>,
    revision: u64,
}

impl OverlayScene {
    fn has_active_selection_visual(&self) -> bool {
        self.selection_poly
            .as_ref()
            .is_some_and(|(_, ts)| ts.elapsed() < Duration::from_millis(1600))
    }

    fn has_active_cua_cursor(&self) -> bool {
        self.show_cua_effects
            && self.cua_cursor.as_ref().is_some_and(|c| {
                self.cua_cursor_live
                    || c.pressing
                    || c.last_updated.elapsed() < Duration::from_millis(2350)
            })
    }

    fn is_empty(&self) -> bool {
        self.primitives.is_empty()
            && self.confirm_ring.is_none()
            && self.ripples.is_empty()
            && !self.has_active_selection_visual()
            && !self.has_active_cua_cursor()
    }

    fn selection_contains_point(&self, px: f32, py: f32, margin: f32) -> bool {
        if let Some((x0, y0, x1, y1)) = self.selection_bbox {
            if px >= x0 - margin && px <= x1 + margin && py >= y0 - margin && py <= y1 + margin {
                return true;
            }
        }
        for &idx in &self.selected_indices {
            if let Some(p) = self.primitives.get(idx) {
                let (x0, y0, x1, y1) = p.bounds();
                if px >= x0 - margin && px <= x1 + margin && py >= y0 - margin && py <= y1 + margin
                {
                    return true;
                }
            }
        }
        false
    }

    fn has_labels(&self) -> bool {
        self.primitives
            .iter()
            .any(|p| matches!(p, DrawPrimitive::Label { .. }))
    }

    fn alloc_uid(&mut self) -> u64 {
        self.next_uid = self.next_uid.wrapping_add(1).max(1);
        self.next_uid
    }

    fn ensure_parallel_vecs(&mut self, now: Instant) {
        if self.primitive_times.len() != self.primitives.len() {
            self.primitive_times.resize(self.primitives.len(), now);
        }
        while self.primitive_uids.len() < self.primitives.len() {
            let uid = self.alloc_uid();
            self.primitive_uids.push(uid);
        }
        if self.primitive_uids.len() > self.primitives.len() {
            self.primitive_uids.truncate(self.primitives.len());
        }
    }

    fn has_active_primitive_animation(&self) -> bool {
        let now = Instant::now();
        self.primitives.iter().enumerate().any(|(i, p)| {
            let age = self
                .primitive_times
                .get(i)
                .map(|t| now.saturating_duration_since(*t).as_secs_f32())
                .unwrap_or(10.0);
            match p {
                DrawPrimitive::Label { text, .. } => age < label_reveal_duration_s(text) + 0.30,
                _ => age < 0.40,
            }
        })
    }

    fn hit_test_point(&self, px: f32, py: f32) -> OverlayHitResult {
        // Prioritize the visible `×` dismiss badge on currently hovered or selected annotations.
        for active_uid in [self.hovered_uid, self.selected_uid].into_iter().flatten() {
            if let Some(t) = self.hit_targets.iter().find(|h| h.key_uid == active_uid) {
                let d = (px - t.close_cx).hypot(py - t.close_cy);
                if d <= t.close_r + 4.5 {
                    return OverlayHitResult::Close(t.key_uid);
                }
            }
        }
        // Check front-most to back-most annotation bodies.
        for t in self.hit_targets.iter().rev() {
            let (x, y, w, h) = t.rect;
            let pad = if t.is_label_card { 3.0 } else { 6.0 };
            if px >= x - pad && px <= x + w + pad && py >= y - pad && py <= y + h + pad {
                return OverlayHitResult::Body(t.key_uid);
            }
        }
        OverlayHitResult::None
    }

    /// Tiered AI self-interaction hit-test: separates Tier 1 draggable/closable annotations
    /// from Tier 2 passthrough surfaces (giant backdrops, large unhovered hollow interiors,
    /// confirm rings, click ripples, and blank canvas).
    fn classify_ai_target(&self, px: f32, py: f32) -> OverlayAiTarget {
        if !self.enabled {
            return OverlayAiTarget::Passthrough;
        }
        // 1. Prioritize visible `×` close badge on currently hovered or selected Tier 1 targets.
        for active_uid in [self.hovered_uid, self.selected_uid].into_iter().flatten() {
            if let Some(t) = self
                .hit_targets
                .iter()
                .find(|h| h.key_uid == active_uid && !h.is_backdrop)
            {
                let d = (px - t.close_cx).hypot(py - t.close_cy);
                if d <= t.close_r + 5.0 {
                    return OverlayAiTarget::CloseButton(t.key_uid);
                }
            }
        }
        // 2. Check front-most to back-most Tier 1 draggable annotation targets.
        for t in self.hit_targets.iter().rev() {
            if t.is_backdrop {
                // Tier 2: giant screen-spanning backdrop frames never hijack AI drags.
                continue;
            }
            let (x, y, w, h) = t.rect;
            let pad = if t.is_label_card { 4.0 } else { 8.0 };
            if px < x - pad || px > x + w + pad || py < y - pad || py > y + h + pad {
                continue;
            }
            // Label cards are always Tier 1 draggable anywhere on the card.
            if t.is_label_card {
                return OverlayAiTarget::DraggableBody(t.key_uid);
            }
            // Already hovered/selected or compact (<= 240x240) shapes & groups are draggable anywhere inside.
            if self.hovered_uid == Some(t.key_uid)
                || self.selected_uid == Some(t.key_uid)
                || (w <= 240.0 && h <= 240.0)
            {
                return OverlayAiTarget::DraggableBody(t.key_uid);
            }
            // For large unhovered non-label frames (> 240px), only grabbing a painted stroke/border/filled
            // surface starts an annotation drag — empty hollow interior passes through to desktop UI!
            let hits_member = self
                .primitives
                .iter()
                .zip(self.primitive_uids.iter())
                .any(|(prim, uid)| t.uids.contains(uid) && primitive_ai_drag_hit(prim, px, py));
            if hits_member {
                return OverlayAiTarget::DraggableBody(t.key_uid);
            }
        }
        OverlayAiTarget::Passthrough
    }

    fn remove_uids(&mut self, uids: &[u64]) -> bool {
        if uids.is_empty() {
            return false;
        }
        let now = Instant::now();
        self.ensure_parallel_vecs(now);
        let mut next_prims = Vec::with_capacity(self.primitives.len());
        let mut next_times = Vec::with_capacity(self.primitives.len());
        let mut next_uids = Vec::with_capacity(self.primitives.len());
        let mut removed = false;
        for ((p, t), u) in self
            .primitives
            .drain(..)
            .zip(self.primitive_times.drain(..))
            .zip(self.primitive_uids.drain(..))
        {
            if uids.contains(&u) {
                removed = true;
            } else {
                next_prims.push(p);
                next_times.push(t);
                next_uids.push(u);
            }
        }
        self.primitives = next_prims;
        self.primitive_times = next_times;
        self.primitive_uids = next_uids;
        if removed {
            if self.hovered_uid.is_some_and(|u| uids.contains(&u)) {
                self.hovered_uid = None;
                self.hovered_close = false;
            }
            if self.selected_uid.is_some_and(|u| uids.contains(&u)) {
                self.selected_uid = None;
            }
            if self
                .drag_state
                .as_ref()
                .is_some_and(|d| uids.contains(&d.key_uid))
            {
                self.drag_state = None;
            }
            self.hit_targets.retain(|h| !uids.contains(&h.key_uid));
            self.selected_indices.clear();
            self.revision = self.revision.wrapping_add(1);
        }
        removed
    }

    fn translate_uids(&mut self, uids: &[u64], dx: f32, dy: f32) -> bool {
        if uids.is_empty() || (dx.abs() < 0.01 && dy.abs() < 0.01) {
            return false;
        }
        let now = Instant::now();
        self.ensure_parallel_vecs(now);
        let mut moved = false;
        for (p, &u) in self.primitives.iter_mut().zip(self.primitive_uids.iter()) {
            if uids.contains(&u) {
                p.translate_in_place(dx, dy);
                moved = true;
            }
        }
        if moved {
            for t in &mut self.hit_targets {
                if uids.contains(&t.key_uid) {
                    t.rect.0 += dx;
                    t.rect.1 += dy;
                    t.close_cx += dx;
                    t.close_cy += dy;
                }
            }
            self.revision = self.revision.wrapping_add(1);
        }
        moved
    }

    fn update_label_sampled_bg(&mut self, uids: &[u64], sampled: Option<(u8, u8, u8, f32)>) {
        if uids.is_empty() {
            return;
        }
        let mut changed = false;
        for (p, &u) in self.primitives.iter_mut().zip(self.primitive_uids.iter()) {
            if uids.contains(&u) {
                if let DrawPrimitive::Label {
                    bg: None,
                    sampled_bg,
                    ..
                } = p
                {
                    if *sampled_bg != sampled {
                        *sampled_bg = sampled;
                        changed = true;
                    }
                }
            }
        }
        if changed {
            self.revision = self.revision.wrapping_add(1);
        }
    }

    fn upsert(&mut self, mut item: DrawPrimitive) {
        let now = Instant::now();
        self.ensure_parallel_vecs(now);
        if let Some(id) = item.id().map(str::to_string) {
            if let Some(pos) = self.primitives.iter().position(|p| p.id() == Some(id.as_str())) {
                // Preserve original creation timestamp and sampled desktop color across live `delta` updates
                if let (
                    DrawPrimitive::Label {
                        sampled_bg: old_sampled,
                        ..
                    },
                    DrawPrimitive::Label {
                        sampled_bg: new_sampled,
                        ..
                    },
                ) = (&self.primitives[pos], &mut item)
                {
                    if old_sampled.is_some() {
                        *new_sampled = *old_sampled;
                    }
                }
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
                    if let (
                        DrawPrimitive::Label {
                            sampled_bg: old_sampled,
                            ..
                        },
                        DrawPrimitive::Label {
                            sampled_bg: new_sampled,
                            ..
                        },
                    ) = (&self.primitives[pos], &mut item)
                    {
                        if old_sampled.is_some() {
                            *new_sampled = *old_sampled;
                        }
                    }
                    self.primitives[pos] = item;
                    self.revision = self.revision.wrapping_add(1);
                    return;
                }
            }
        }
        let uid = self.alloc_uid();
        self.primitives.push(item);
        self.primitive_times.push(now);
        self.primitive_uids.push(uid);
        if self.primitives.len() > 256 {
            let dropped = self.primitive_uids.remove(0);
            self.primitives.remove(0);
            self.primitive_times.remove(0);
            if self.hovered_uid == Some(dropped) {
                self.hovered_uid = None;
            }
            if self.selected_uid == Some(dropped) {
                self.selected_uid = None;
            }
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
        self.ensure_parallel_vecs(now);
        let mut next = Vec::with_capacity(self.primitives.len());
        let mut next_times = Vec::with_capacity(self.primitives.len());
        let mut next_uids = Vec::with_capacity(self.primitives.len());
        let mut changed = false;
        let old_prims = std::mem::take(&mut self.primitives);
        let old_times: Vec<Instant> = self.primitive_times.drain(..).collect();
        let old_uids: Vec<u64> = self.primitive_uids.drain(..).collect();

        for ((prim, ts), uid) in old_prims
            .into_iter()
            .zip(old_times.into_iter())
            .zip(old_uids.into_iter())
        {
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
                        next_uids.push(uid);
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
                            let nu = self.alloc_uid();
                            next_uids.push(nu);
                        }
                    }
                }
                DrawPrimitive::Polyline {
                    id,
                    points,
                    stroke,
                    width,
                    arrowhead,
                } => {
                    let threshold = radius + width * 0.5;
                    let pieces = split_polyline_outside_eraser(&points, eraser_pts, threshold);
                    if pieces.len() == 1 && pieces[0].len() == points.len() {
                        next.push(DrawPrimitive::Polyline {
                            id,
                            points,
                            stroke,
                            width,
                            arrowhead,
                        });
                        next_times.push(ts);
                        next_uids.push(uid);
                    } else {
                        changed = true;
                        let total = pieces.len();
                        for (pi, seg) in pieces.into_iter().enumerate() {
                            next.push(DrawPrimitive::Polyline {
                                id: None,
                                points: seg,
                                stroke,
                                width,
                                arrowhead: arrowhead && pi + 1 == total,
                            });
                            next_times.push(ts);
                            let nu = self.alloc_uid();
                            next_uids.push(nu);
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
                        next_uids.push(uid);
                    }
                }
            }
        }

        self.primitives = next;
        self.primitive_times = next_times;
        self.primitive_uids = next_uids;
        if changed {
            self.selected_indices.clear();
            self.hovered_uid = None;
            self.hovered_close = false;
            self.selected_uid = None;
            self.drag_state = None;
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

    /// Updates the branded Skydive CUA pointer overlay position/press state during AI desktop control.
    pub fn update_cua_cursor(
        self: &Arc<Self>,
        screen_x: i32,
        screen_y: i32,
        pressing: Option<bool>,
        clicked: bool,
    ) {
        let should_run = self
            .scene
            .lock()
            .map(|s| s.enabled && s.show_cua_effects)
            .unwrap_or(false);
        if !should_run {
            return;
        }
        self.ensure_started();
        let now = Instant::now();
        let sx = screen_x as f32;
        let sy = screen_y as f32;
        if let Ok(mut s) = self.scene.lock() {
            let prev = s.cua_cursor.take();
            let (tilt_deg, prev_pressing, prev_click) = if let Some(p) = prev {
                let dx = sx - p.screen_x;
                let target_tilt = (dx * 0.35).clamp(-9.0, 9.0);
                let smoothed = p.tilt_deg * 0.65 + target_tilt * 0.35;
                (smoothed, p.pressing, p.last_click_at)
            } else {
                (0.0, false, None)
            };
            s.cua_cursor = Some(CuaCursorState {
                screen_x: sx,
                screen_y: sy,
                tilt_deg,
                last_updated: now,
                last_click_at: if clicked { Some(now) } else { prev_click },
                pressing: pressing.unwrap_or(prev_pressing),
            });
            s.revision = s.revision.wrapping_add(1);
        }
    }

    /// Marks whether a live interactive AI session owns an always-visible independent CUA pointer.
    /// While `live == true`, the branded vector cursor stays visible on screen without fading out,
    /// matching official Skydive's dedicated always-on AI pointer; `live == false` hides it cleanly.
    pub fn set_cua_cursor_live(self: &Arc<Self>, live: bool, init_x: i32, init_y: i32) {
        let should_start = self.set_cua_cursor_live_state(live, init_x, init_y);
        if should_start {
            self.ensure_started();
        }
    }

    fn set_cua_cursor_live_state(&self, live: bool, init_x: i32, init_y: i32) -> bool {
        let mut should_start = false;
        if let Ok(mut s) = self.scene.lock() {
            s.cua_cursor_live = live;
            if live {
                if s.cua_cursor.is_none() {
                    s.cua_cursor = Some(CuaCursorState {
                        screen_x: init_x as f32,
                        screen_y: init_y as f32,
                        tilt_deg: 0.0,
                        last_updated: Instant::now(),
                        last_click_at: None,
                        pressing: false,
                    });
                }
                should_start = s.enabled && s.show_cua_effects;
            } else {
                s.cua_cursor = None;
            }
            s.revision = s.revision.wrapping_add(1);
        }
        should_start
    }

    /// Immediately hides the branded AI CUA pointer (e.g., on session stop).
    pub fn clear_cua_cursor(&self) {
        if let Ok(mut s) = self.scene.lock() {
            let had = s.cua_cursor.take().is_some() || s.cua_cursor_live;
            s.cua_cursor_live = false;
            if had {
                s.revision = s.revision.wrapping_add(1);
            }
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
        let now = Instant::now();
        if let Ok(mut s) = self.scene.lock() {
            s.ripples.push(ClickRipple {
                screen_x: screen_x as f32,
                screen_y: screen_y as f32,
                started: now,
                color: col,
            });
            let tilt = s.cua_cursor.as_ref().map(|c| c.tilt_deg).unwrap_or(0.0);
            s.cua_cursor = Some(CuaCursorState {
                screen_x: screen_x as f32,
                screen_y: screen_y as f32,
                tilt_deg: tilt,
                last_updated: now,
                last_click_at: Some(now),
                pressing: false,
            });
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
            s.selection_bbox = None;
            s.selected_indices.clear();
            s.primitives.clear();
            s.primitive_times.clear();
            s.primitive_uids.clear();
            s.hit_targets.clear();
            s.hovered_uid = None;
            s.hovered_close = false;
            s.selected_uid = None;
            s.drag_state = None;
            s.revision = s.revision.wrapping_add(1);
        }
    }

    /// Classifies a screen point for tiered AI self-interaction (Tier 1 draggable/closable vs Tier 2 passthrough).
    pub fn classify_ai_target(&self, sx: i32, sy: i32) -> OverlayAiTarget {
        self.scene
            .lock()
            .map(|s| s.classify_ai_target(sx as f32, sy as f32))
            .unwrap_or(OverlayAiTarget::Passthrough)
    }

    /// Syncs visual hover chrome (`×` badge + subtle grab outline) when the AI moves the pointer.
    pub fn sync_ai_hover(&self, sx: i32, sy: i32) {
        if let Ok(mut s) = self.scene.lock() {
            if s.drag_state.is_some() {
                return;
            }
            let (next_hover, next_close) = match s.classify_ai_target(sx as f32, sy as f32) {
                OverlayAiTarget::CloseButton(u) => (Some(u), true),
                OverlayAiTarget::DraggableBody(u) => (Some(u), false),
                OverlayAiTarget::Passthrough => (None, false),
            };
            if s.hovered_uid != next_hover || s.hovered_close != next_close {
                s.hovered_uid = next_hover;
                s.hovered_close = next_close;
                s.revision = s.revision.wrapping_add(1);
            }
        }
    }

    /// Begins a Tier 1 AI annotation drag at screen coordinate `(sx, sy)`.
    /// Returns `true` if a Tier 1 draggable annotation was grabbed, `false` for Tier 2 / empty space.
    pub fn begin_ai_drag(&self, sx: i32, sy: i32) -> bool {
        if let Ok(mut s) = self.scene.lock() {
            if let OverlayAiTarget::DraggableBody(uid) = s.classify_ai_target(sx as f32, sy as f32)
            {
                if let Some(target) = s.hit_targets.iter().find(|h| h.key_uid == uid).cloned() {
                    s.selected_uid = Some(target.key_uid);
                    s.hovered_uid = Some(target.key_uid);
                    s.hovered_close = false;
                    s.drag_state = Some(OverlayDragState {
                        key_uid: target.key_uid,
                        uids: target.uids,
                        is_label_card: target.is_label_card,
                        has_explicit_bg: target.has_explicit_bg,
                        last_x: sx,
                        last_y: sy,
                        moved_dist: 0.0,
                    });
                    s.revision = s.revision.wrapping_add(1);
                    return true;
                }
            }
        }
        false
    }

    /// Translates the currently AI-dragged Tier 1 annotation (or group) to screen coordinate `(sx, sy)`.
    pub fn update_ai_drag(&self, sx: i32, sy: i32) -> bool {
        if let Ok(mut s) = self.scene.lock() {
            if let Some(mut drag) = s.drag_state.take() {
                let dx = (sx - drag.last_x) as f32;
                let dy = (sy - drag.last_y) as f32;
                drag.last_x = sx;
                drag.last_y = sy;
                drag.moved_dist += dx.hypot(dy);
                let uids = drag.uids.clone();
                s.drag_state = Some(drag);
                s.translate_uids(&uids, dx, dy);
                return true;
            }
        }
        false
    }

    /// Finishes an active AI annotation drag and refreshes adaptive frosted backdrop tint for moved label cards.
    pub fn end_ai_drag(&self) {
        let finished = if let Ok(mut s) = self.scene.lock() {
            let d = s.drag_state.take();
            if d.is_some() {
                let rect = d.as_ref().and_then(|dd| {
                    s.hit_targets
                        .iter()
                        .find(|h| h.key_uid == dd.key_uid)
                        .map(|h| h.rect)
                });
                // Clear sticky AI selection ring on drop; `hovered_uid` stays synced until pointer moves off.
                s.selected_uid = None;
                s.revision = s.revision.wrapping_add(1);
                d.map(|dd| (dd, rect))
            } else {
                None
            }
        } else {
            None
        };
        if let Some((drag, maybe_rect)) = finished {
            if drag.is_label_card && !drag.has_explicit_bg && drag.moved_dist > 18.0 {
                if let Some((rx, ry, rw, rh)) = maybe_rect {
                    let sample_y = if ry > 28.0 {
                        (ry - 18.0) as i32
                    } else {
                        (ry + rh + 8.0) as i32
                    };
                    let sampled = win32::sample_screen_region_rgb(
                        rx as i32,
                        sample_y,
                        (rw as i32).clamp(48, 420),
                        14,
                    );
                    if let Ok(mut s) = self.scene.lock() {
                        s.update_label_sampled_bg(&drag.uids, sampled);
                    }
                }
            }
        }
    }

    /// Dismisses a Tier 1 annotation (or overlapping annotation group) when the AI clicks its `×` badge.
    pub fn dismiss_ai_target(&self, key_uid: u64) -> bool {
        if let Ok(mut s) = self.scene.lock() {
            let uids = s
                .hit_targets
                .iter()
                .find(|h| h.key_uid == key_uid && !h.is_backdrop)
                .map(|h| h.uids.clone());
            if let Some(uids) = uids {
                return s.remove_uids(&uids);
            }
        }
        false
    }

    /// Temporarily forces the interactive annotation overlay completely click-through
    /// while remote CUA pointer actions (`move`/`click`/`drag`/`scroll`) are executing.
    pub fn set_click_through(&self, passthrough: bool) {
        OVERLAY_FORCE_PASSTHROUGH.store(passthrough, Ordering::Release);
        let raw = OVERLAY_HWND_RAW.load(Ordering::Acquire);
        if raw != 0 {
            let hw = raw as win32::HWND;
            unsafe {
                let ex = win32::GetWindowLongPtrW(hw, win32::GWL_EXSTYLE);
                let next = if passthrough {
                    ex | (win32::WS_EX_TRANSPARENT as isize)
                } else {
                    ex & !(win32::WS_EX_TRANSPARENT as isize)
                };
                if next != ex {
                    win32::SetWindowLongPtrW(hw, win32::GWL_EXSTYLE, next);
                    let _ = win32::SetWindowPos(
                        hw,
                        ptr::null_mut(),
                        0,
                        0,
                        0,
                        0,
                        win32::SWP_NOMOVE
                            | win32::SWP_NOSIZE
                            | win32::SWP_NOZORDER
                            | win32::SWP_NOACTIVATE
                            | win32::SWP_FRAMECHANGED,
                    );
                }
            }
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
                    let mut resample_labels: Vec<(Vec<u64>, (f32, f32, f32, f32))> = Vec::new();
                    if let Ok(mut s) = self.scene.lock() {
                        match gesture.as_str() {
                            "clear" | "deselect" => {
                                s.selected_indices.clear();
                                s.selection_poly = None;
                                s.selection_bbox = None;
                                s.revision = s.revision.wrapping_add(1);
                            }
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
                                    let now = Instant::now();
                                    s.ensure_parallel_vecs(now);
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
                                    idx = 0;
                                    s.primitive_uids.retain(|_| {
                                        let keep = keep_mask.get(idx).copied().unwrap_or(true);
                                        idx += 1;
                                        keep
                                    });
                                    s.selected_indices.clear();
                                    s.selection_poly = None;
                                    s.selection_bbox = None;
                                    s.hovered_uid = None;
                                    s.selected_uid = None;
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
                                    let start = pts[0];
                                    let end = *pts.last().unwrap();
                                    let move_dist = (end.0 - start.0).hypot(end.1 - start.1);
                                    let is_closed_loop = pts.len() >= 4 && move_dist <= 28.0;
                                    let starts_in_sel =
                                        s.selection_contains_point(start.0, start.1, 44.0);
                                    let is_move_gesture = !s.selected_indices.is_empty()
                                        && (gesture == "move"
                                            || gesture == "drag"
                                            || (!is_closed_loop
                                                && starts_in_sel
                                                && move_dist >= 4.0));

                                    if is_move_gesture {
                                        // Official Skydive 2-step selection drag-move:
                                        // 1) Closed lasso `selection [p0,p1,p2,p3,p0]` selects annotations
                                        // 2) Open drag `selection [start_inside, dest]` translates them!
                                        let dx = end.0 - start.0;
                                        let dy = end.1 - start.1;
                                        let now = Instant::now();
                                        s.ensure_parallel_vecs(now);
                                        let moved_uids: Vec<u64> = s
                                            .selected_indices
                                            .iter()
                                            .filter_map(|&idx| s.primitive_uids.get(idx).copied())
                                            .collect();
                                        if s.translate_uids(&moved_uids, dx, dy) {
                                            if let Some((bx0, by0, bx1, by1)) = s.selection_bbox {
                                                s.selection_bbox =
                                                    Some((bx0 + dx, by0 + dy, bx1 + dx, by1 + dy));
                                            }
                                            if let Some((ref mut poly, ref mut ts)) =
                                                s.selection_poly
                                            {
                                                for pt in poly.iter_mut() {
                                                    pt.0 += dx;
                                                    pt.1 += dy;
                                                }
                                                *ts = now;
                                            }
                                            for t in &s.hit_targets {
                                                if t.is_label_card
                                                    && !t.has_explicit_bg
                                                    && t.uids
                                                        .iter()
                                                        .any(|u| moved_uids.contains(u))
                                                {
                                                    resample_labels
                                                        .push((t.uids.clone(), t.rect));
                                                }
                                            }
                                        }
                                    } else {
                                        let now = Instant::now();
                                        s.ensure_parallel_vecs(now);
                                        let (rx0, ry0, rx1, ry1) = points_bbox(&pts);
                                        let mut chosen_set = Vec::new();
                                        let mut sel_x0 = rx0;
                                        let mut sel_y0 = ry0;
                                        let mut sel_x1 = rx1;
                                        let mut sel_y1 = ry1;
                                        for (i, prim) in s.primitives.iter().enumerate() {
                                            let uid = s.primitive_uids[i];
                                            let (px0, py0, px1, py1) = s
                                                .hit_targets
                                                .iter()
                                                .find(|t| t.uids.contains(&uid))
                                                .map(|t| {
                                                    (
                                                        t.rect.0,
                                                        t.rect.1,
                                                        t.rect.0 + t.rect.2,
                                                        t.rect.1 + t.rect.3,
                                                    )
                                                })
                                                .unwrap_or_else(|| prim.bounds());
                                            if px0 <= rx1 + 4.0
                                                && px1 >= rx0 - 4.0
                                                && py0 <= ry1 + 4.0
                                                && py1 >= ry0 - 4.0
                                            {
                                                chosen_set.push(i);
                                                sel_x0 = sel_x0.min(px0);
                                                sel_y0 = sel_y0.min(py0);
                                                sel_x1 = sel_x1.max(px1);
                                                sel_y1 = sel_y1.max(py1);
                                            }
                                        }
                                        s.selected_indices = chosen_set;
                                        s.selection_bbox =
                                            Some((sel_x0, sel_y0, sel_x1, sel_y1));
                                        s.selection_poly = Some((pts, now));
                                        s.revision = s.revision.wrapping_add(1);
                                    }
                                }
                            }
                        }
                    }
                    if self.thread_started.load(Ordering::Acquire) {
                        for (uids, (rx, ry, rw, rh)) in resample_labels {
                            let sample_y = if ry > 28.0 {
                                (ry - 18.0) as i32
                            } else {
                                (ry + rh + 8.0) as i32
                            };
                            let sampled = win32::sample_screen_region_rgb(
                                rx as i32,
                                sample_y,
                                (rw as i32).clamp(48, 420),
                                14,
                            );
                            if let Ok(mut s) = self.scene.lock() {
                                s.update_label_sampled_bg(&uids, sampled);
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
                        let lx = sx(px);
                        let ly = sy(py);
                        let already_has_sample = self
                            .scene
                            .lock()
                            .ok()
                            .is_some_and(|s| {
                                id.as_deref().is_some_and(|cid| {
                                    s.primitives.iter().any(|p| p.id() == Some(cid))
                                })
                            });
                        let sampled_bg = if !already_has_sample
                            && self.thread_started.load(Ordering::Acquire)
                        {
                            let est_w = ((txt.chars().count().max(4) as f32) * scaled_size * 0.72)
                                .clamp(96.0, 420.0) as i32;
                            let est_h = (scaled_size * 1.8).clamp(32.0, 96.0) as i32;
                            win32::sample_screen_region_rgb(
                                (lx - 8.0) as i32,
                                (ly - est_h as f32 * 0.5) as i32,
                                est_w,
                                est_h,
                            )
                        } else {
                            None
                        };
                        if let Ok(mut s) = self.scene.lock() {
                            let active_bg = s.label_bg;
                            s.upsert(DrawPrimitive::Label {
                                id,
                                x: lx,
                                y: ly,
                                text: txt,
                                color: col,
                                size: scaled_size,
                                emphasized: false,
                                bg: active_bg,
                                sampled_bg,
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
                        * scale_r
                        * 0.72;
                    let stroke_pts = if pts.len() == 1 {
                        vec![pts[0], (pts[0].0 + 0.5, pts[0].1)]
                    } else {
                        pts
                    };
                    if let Ok(mut s) = self.scene.lock() {
                        // Official Skydive renders `pen..pen7` faithfully without inventing
                        // synthetic arrowheads: the model draws arrows itself using explicit
                        // shaft + barb strokes, so auto-adding arrowheads on 2-point pen
                        // strokes caused double/backward barbs at every arrow tip.
                        let is_arrow = tool == "arrow";
                        s.upsert(DrawPrimitive::Polyline {
                            id,
                            points: stroke_pts,
                            stroke: col,
                            width: width.clamp(1.5, 40.0),
                            arrowhead: is_arrow,
                        });
                        if !is_arrow {
                            symmetrize_recent_pen_arrowhead(&mut s.primitives, scale_r);
                        }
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
            "line" | "polyline" | "arrow" => {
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
                            arrowhead: ctype == "arrow",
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
                    let lx = sx(x);
                    let ly = sy(y);
                    let clamped_size = size.clamp(15.0, 44.0);
                    let already_has_sample = self
                        .scene
                        .lock()
                        .ok()
                        .is_some_and(|s| {
                            id.as_deref().is_some_and(|cid| {
                                s.primitives.iter().any(|p| p.id() == Some(cid))
                            })
                        });
                    let sampled_bg = if !already_has_sample
                        && self.thread_started.load(Ordering::Acquire)
                    {
                        let est_w = ((txt.chars().count().max(4) as f32) * clamped_size * 0.72)
                            .clamp(96.0, 420.0) as i32;
                        let est_h = (clamped_size * 1.8).clamp(32.0, 96.0) as i32;
                        win32::sample_screen_region_rgb(
                            (lx - 8.0) as i32,
                            (ly - est_h as f32 * 0.5) as i32,
                            est_w,
                            est_h,
                        )
                    } else {
                        None
                    };
                    if let Ok(mut s) = self.scene.lock() {
                        let active_bg = s.label_bg;
                        s.upsert(DrawPrimitive::Label {
                            id,
                            x: lx,
                            y: ly,
                            text: txt,
                            color,
                            size: clamped_size,
                            emphasized,
                            bg: active_bg,
                            sampled_bg,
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
    uid: u64,
    age_s: f32,
    x: f32,
    y: f32,
    text: &'a str,
    color: (u8, u8, u8, f32),
    size: f32,
    emphasized: bool,
    bg: Option<(u8, u8, u8, f32)>,
    sampled_bg: Option<(u8, u8, u8, f32)>,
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

/// Total duration (seconds) for smooth character-by-character pop-in of a `text1` / `label` reply.
/// Short replies (~3-14 chars) pop out at ~22 chars/sec (~45ms/char) like native Skydive;
/// longer replies accelerate smoothly so total reveal stays snappy (<= 1.05s).
fn label_reveal_duration_s(text: &str) -> f32 {
    let total = text.chars().count();
    if total <= 1 {
        return 0.08;
    }
    let rate = if total <= 14 {
        22.0f32
    } else {
        (22.0 + (total - 14) as f32 * 0.95).clamp(22.0, 58.0)
    };
    (total as f32 / rate).clamp(0.12, 1.05)
}

/// Trailing circular ink dot (`●`) shown right behind the active character during per-char
/// text reveal, with gentle breathing pulse and smooth 260ms fade-out once typing completes.
fn label_typing_dot_state(text: &str, age_s: f32) -> Option<(f32, f32)> {
    if text.is_empty() || age_s < 0.0 {
        return None;
    }
    let dur = label_reveal_duration_s(text);
    let fade_s = 0.26f32;
    if age_s < dur {
        let pulse = 0.92 + 0.11 * (age_s * 14.0).sin().abs();
        Some((0.92, pulse))
    } else if age_s < dur + fade_s {
        let t = ((age_s - dur) / fade_s).clamp(0.0, 1.0);
        let ease = 1.0 - t * t;
        Some((0.92 * ease, 0.55 + 0.45 * ease))
    } else {
        None
    }
}

/// Checks whether the most recently added `pen` stroke completes a model-drawn arrow
/// (either a 3-stroke `shaft + barb1 + barb2` or a 2-stroke `shaft + 3-pt V-head` sharing
/// the same tip vertex and color), and snaps both arrowhead wings symmetrically (`±27.5°`,
/// matched wing length) around the shaft's exact arrival direction at the tip.
///
/// This fixes lopsided LLM integer coordinates (e.g. `12°` on one wing and `43°` on the other)
/// so the shaft always sits centered between the two wings without ever inventing arrowheads
/// on ordinary lines, boxes, checkmarks, or diagrams.
fn symmetrize_recent_pen_arrowhead(primitives: &mut [DrawPrimitive], scale_r: f32) {
    let n = primitives.len();
    if n < 2 {
        return;
    }
    let last_idx = n - 1;
    let (last_pts, last_col) = match &primitives[last_idx] {
        DrawPrimitive::Polyline {
            points,
            stroke,
            arrowhead: false,
            ..
        } if points.len() == 2 || points.len() == 3 => (points.clone(), *stroke),
        _ => return,
    };

    let same_col = |a: (u8, u8, u8, f32), b: (u8, u8, u8, f32)| -> bool {
        a.0 == b.0 && a.1 == b.1 && a.2 == b.2 && (a.3 - b.3).abs() <= 0.08
    };
    let tip_tol = (8.0 * scale_r).clamp(6.0, 20.0);
    let max_barb_len = (46.0 * scale_r).clamp(24.0, 96.0);
    let min_barb_len = (4.0 * scale_r).clamp(3.0, 14.0);
    let search_start = last_idx.saturating_sub(8);

    // Helper: extracts shaft arrival info `(tip, back_unit_dir, total_len)` from a candidate shaft.
    let shaft_info = |pts: &[(f32, f32)]| -> Option<((f32, f32), (f32, f32), f32)> {
        if pts.len() < 2 {
            return None;
        }
        let mut total_len = 0.0f32;
        for seg in pts.windows(2) {
            total_len += (seg[1].0 - seg[0].0).hypot(seg[1].1 - seg[0].1);
        }
        let tip = *pts.last()?;
        let prev = pts[pts.len() - 2];
        let seg_len = (tip.0 - prev.0).hypot(tip.1 - prev.1);
        if total_len < (26.0 * scale_r).clamp(20.0, 60.0) || seg_len < 4.0 {
            return None;
        }
        // Unit vector pointing BACKWARD along the shaft away from the tip
        let back = ((prev.0 - tip.0) / seg_len, (prev.1 - tip.1) / seg_len);
        Some((tip, back, total_len))
    };

    // Validate a pair of candidate barb vectors `(v1, v2)` originating at `tip` relative to `back`.
    let valid_barb_pair = |v1: (f32, f32), v2: (f32, f32), back: (f32, f32), shaft_len: f32| -> Option<(f32, bool)> {
        let l1 = v1.0.hypot(v1.1);
        let l2 = v2.0.hypot(v2.1);
        if l1 < min_barb_len
            || l2 < min_barb_len
            || l1 > max_barb_len
            || l2 > max_barb_len
            || l1 > shaft_len * 0.55
            || l2 > shaft_len * 0.55
        {
            return None;
        }
        let ratio = l1.max(l2) / l1.min(l2);
        if ratio > 1.85 {
            return None;
        }
        let u1 = (v1.0 / l1, v1.1 / l1);
        let u2 = (v2.0 / l2, v2.1 / l2);
        let dot1 = u1.0 * back.0 + u1.1 * back.1;
        let dot2 = u2.0 * back.0 + u2.1 * back.1;
        // Both wings must sweep backward at acute angles (~5°..76° from backward shaft direction).
        // Rejects 90° box corners (dot ≈ 0) and forward continuations (dot < 0).
        if !(0.24..=0.996).contains(&dot1) || !(0.24..=0.996).contains(&dot2) {
            return None;
        }
        let cross1 = back.0 * u1.1 - back.1 * u1.0;
        let cross2 = back.0 * u2.1 - back.1 * u2.0;
        // Must be on OPPOSITE sides of the shaft!
        if cross1 * cross2 >= -1e-4 {
            return None;
        }
        let avg_len = ((l1 + l2) * 0.5).clamp(min_barb_len, max_barb_len);
        Some((avg_len, cross1 > 0.0))
    };

    let rotate_dir = |back: (f32, f32), angle_rad: f32| -> (f32, f32) {
        let (sa, ca) = angle_rad.sin_cos();
        (back.0 * ca - back.1 * sa, back.0 * sa + back.1 * ca)
    };
    let wing_angle = 27.5f32.to_radians();

    // Case 1: 2-stroke arrow (`shaft` + 3-point V-head `[w1, tip, w2]`)
    if last_pts.len() == 3 {
        let mid = last_pts[1];
        for s_idx in (search_start..last_idx).rev() {
            let DrawPrimitive::Polyline {
                points: ref s_pts,
                stroke: s_col,
                arrowhead: false,
                ..
            } = primitives[s_idx]
            else {
                continue;
            };
            if !same_col(s_col, last_col) {
                continue;
            }
            let Some((tip, back, shaft_len)) = shaft_info(s_pts) else {
                continue;
            };
            if (mid.0 - tip.0).hypot(mid.1 - tip.1) > tip_tol {
                continue;
            }
            let v1 = (last_pts[0].0 - mid.0, last_pts[0].1 - mid.1);
            let v2 = (last_pts[2].0 - mid.0, last_pts[2].1 - mid.1);
            if let Some((wing_len, v1_pos)) = valid_barb_pair(v1, v2, back, shaft_len) {
                let d1 = rotate_dir(back, if v1_pos { wing_angle } else { -wing_angle });
                let d2 = rotate_dir(back, if v1_pos { -wing_angle } else { wing_angle });
                let w1 = (tip.0 + d1.0 * wing_len, tip.1 + d1.1 * wing_len);
                let w2 = (tip.0 + d2.0 * wing_len, tip.1 + d2.1 * wing_len);
                if let DrawPrimitive::Polyline { ref mut points, .. } = primitives[last_idx] {
                    *points = vec![w1, tip, w2];
                }
                return;
            }
        }
        return;
    }

    // Case 2: 3-stroke arrow (`shaft` + `barb1` + `barb2`, each barb is a 2-point stroke)
    if n < 3 || last_pts.len() != 2 {
        return;
    }
    let barb_vec_at_tip = |pts: &[(f32, f32)], tip: (f32, f32)| -> Option<((f32, f32), bool)> {
        if pts.len() != 2 {
            return None;
        }
        let d0 = (pts[0].0 - tip.0).hypot(pts[0].1 - tip.1);
        let d1 = (pts[1].0 - tip.0).hypot(pts[1].1 - tip.1);
        if d0 <= tip_tol && d0 <= d1 {
            Some(((pts[1].0 - pts[0].0, pts[1].1 - pts[0].1), true))
        } else if d1 <= tip_tol && d1 < d0 {
            Some(((pts[0].0 - pts[1].0, pts[0].1 - pts[1].1), false))
        } else {
            None
        }
    };

    for s_idx in (search_start..last_idx).rev() {
        let (tip, back, shaft_len) = match &primitives[s_idx] {
            DrawPrimitive::Polyline {
                points,
                stroke,
                arrowhead: false,
                ..
            } if same_col(*stroke, last_col) => match shaft_info(points) {
                Some(info) => info,
                None => continue,
            },
            _ => continue,
        };
        let Some((v2, from_tip2)) = barb_vec_at_tip(&last_pts, tip) else {
            continue;
        };
        // Find the sibling barb stroke between `s_idx` and `last_idx` (or right near `s_idx`)
        for b1_idx in (search_start..last_idx).rev() {
            if b1_idx == s_idx {
                continue;
            }
            let (v1, from_tip1) = match &primitives[b1_idx] {
                DrawPrimitive::Polyline {
                    points,
                    stroke,
                    arrowhead: false,
                    ..
                } if same_col(*stroke, last_col) => match barb_vec_at_tip(points, tip) {
                    Some(v) => v,
                    None => continue,
                },
                _ => continue,
            };
            if let Some((wing_len, v1_pos)) = valid_barb_pair(v1, v2, back, shaft_len) {
                let d1 = rotate_dir(back, if v1_pos { wing_angle } else { -wing_angle });
                let d2 = rotate_dir(back, if v1_pos { -wing_angle } else { wing_angle });
                let w1 = (tip.0 + d1.0 * wing_len, tip.1 + d1.1 * wing_len);
                let w2 = (tip.0 + d2.0 * wing_len, tip.1 + d2.1 * wing_len);
                if let DrawPrimitive::Polyline { ref mut points, .. } = primitives[b1_idx] {
                    *points = if from_tip1 { vec![tip, w1] } else { vec![w1, tip] };
                }
                if let DrawPrimitive::Polyline { ref mut points, .. } = primitives[last_idx] {
                    *points = if from_tip2 { vec![tip, w2] } else { vec![w2, tip] };
                }
                return;
            }
        }
    }
}

fn compute_cua_cursor_draw_params(
    c: &CuaCursorState,
    explicit_angle_deg: f32,
    persistent: bool,
) -> Option<(f32, f32, f32, f32, f32, bool)> {
    let age = c.last_updated.elapsed().as_secs_f32();
    if !persistent && !c.pressing && age >= 2.35 {
        return None;
    }
    let alpha = if persistent || c.pressing || age <= 1.80 {
        1.0
    } else {
        let t = ((age - 1.80) / 0.55).clamp(0.0, 1.0);
        (1.0 - t) * (1.0 - t)
    };
    let press_scale = if c.pressing {
        0.88
    } else if let Some(ct) = c.last_click_at {
        let ca = ct.elapsed().as_secs_f32();
        if ca < 0.22 {
            let t = (ca / 0.22).clamp(0.0, 1.0);
            0.88 + 0.12 * (1.0 - (1.0 - t).powi(3))
        } else {
            1.0
        }
    } else {
        1.0
    };
    let angle = if explicit_angle_deg.abs() > 0.5 {
        explicit_angle_deg
    } else {
        c.tilt_deg
    };
    Some((c.screen_x, c.screen_y, angle, alpha, press_scale, c.pressing))
}

/// Returns the character-by-character revealed UTF-8 slice of `text` at `age_s`.
fn revealed_text_prefix(text: &str, age_s: f32) -> &str {
    let total = text.chars().count();
    if total <= 1 || age_s >= label_reveal_duration_s(text) {
        return text;
    }
    let dur = label_reveal_duration_s(text).max(0.05);
    let frac = (age_s / dur).clamp(0.0, 1.0);
    // Ease-out pop rhythm so initial characters appear crisply and finish smoothly
    let eased = 1.0 - (1.0 - frac).powf(1.22);
    let count = ((eased * total as f32).floor() as usize + 1).clamp(1, total);
    if count >= total {
        return text;
    }
    match text.char_indices().nth(count) {
        Some((byte_idx, _)) => &text[..byte_idx],
        None => text,
    }
}

#[derive(Clone, Copy, Debug)]
struct AdaptiveCardStyle {
    fill_top: (u8, u8, u8, f32),
    fill_bot: (u8, u8, u8, f32),
    border: (u8, u8, u8, f32),
    shadow_alpha: f32,
    is_light: bool,
}

#[inline]
fn rgb_luma(r: u8, g: u8, b: u8) -> f32 {
    (0.2126 * (r as f32 / 255.0)
        + 0.7152 * (g as f32 / 255.0)
        + 0.0722 * (b as f32 / 255.0))
        .clamp(0.0, 1.0)
}

#[inline]
fn blend_rgb(a: (u8, u8, u8), b: (u8, u8, u8), t: f32) -> (u8, u8, u8) {
    let k = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| ((x as f32 * (1.0 - k)) + (y as f32 * k)).round().clamp(0.0, 255.0) as u8;
    (mix(a.0, b.0), mix(a.1, b.1), mix(a.2, b.2))
}

/// Resolves an official Skydive-style adaptive frosted backdrop for a label card based on
/// explicit `bg on [COLOR]` or the sampled desktop pixel color/luminance underneath the label.
fn resolve_adaptive_label_style(
    explicit_bg: Option<(u8, u8, u8, f32)>,
    sampled_bg: Option<(u8, u8, u8, f32)>,
) -> AdaptiveCardStyle {
    if let Some((br, bg_g, bb, ba)) = explicit_bg {
        let is_light = rgb_luma(br, bg_g, bb) > 0.58;
        let alpha = ba.clamp(0.86, 0.95);
        let top = (
            br.saturating_add(4),
            bg_g.saturating_add(4),
            bb.saturating_add(4),
            alpha,
        );
        let bot = (
            br.saturating_sub(4),
            bg_g.saturating_sub(4),
            bb.saturating_sub(4),
            alpha,
        );
        let border = if is_light {
            (0, 0, 0, 0.10)
        } else {
            (255, 255, 255, 0.12)
        };
        let shadow_alpha = if is_light { 0.17 } else { 0.30 };
        return AdaptiveCardStyle {
            fill_top: top,
            fill_bot: bot,
            border,
            shadow_alpha,
            is_light,
        };
    }

    let (sr, sg, sb, luma) = sampled_bg.unwrap_or((30, 34, 42, 0.13));
    if luma >= 0.55 {
        // Light desktop / white PDF / light webpage -> sleek porcelain frosted card softly tinted
        // toward the underlying page hue (warm ivory on cream paper, cool frost on light-blue UI).
        let base = blend_rgb((252, 252, 254), (sr, sg, sb), 0.16);
        AdaptiveCardStyle {
            fill_top: (
                base.0.saturating_add(2),
                base.1.saturating_add(2),
                base.2.saturating_add(2),
                0.94,
            ),
            fill_bot: (
                base.0.saturating_sub(6),
                base.1.saturating_sub(6),
                base.2.saturating_sub(5),
                0.93,
            ),
            border: (15, 20, 30, 0.11),
            shadow_alpha: 0.17,
            is_light: true,
        }
    } else if luma <= 0.38 {
        // Dark IDE / terminal / dark desktop -> elevated obsidian glass tinted subtly by ambient hue.
        let lifted_sample = (
            sr.saturating_add(22),
            sg.saturating_add(24),
            sb.saturating_add(28),
        );
        let base = blend_rgb((34, 36, 42), lifted_sample, 0.24);
        AdaptiveCardStyle {
            fill_top: (
                base.0.saturating_add(5),
                base.1.saturating_add(5),
                base.2.saturating_add(6),
                0.92,
            ),
            fill_bot: (
                base.0.saturating_sub(5),
                base.1.saturating_sub(5),
                base.2.saturating_sub(4),
                0.92,
            ),
            border: (255, 255, 255, 0.13),
            shadow_alpha: 0.32,
            is_light: false,
        }
    } else if luma >= 0.47 {
        // Bright mid-tone / pastel / colorful header -> harmoniously tinted light glass card.
        let base = blend_rgb((248, 250, 253), (sr, sg, sb), 0.22);
        AdaptiveCardStyle {
            fill_top: (base.0, base.1, base.2, 0.94),
            fill_bot: (
                base.0.saturating_sub(7),
                base.1.saturating_sub(7),
                base.2.saturating_sub(6),
                0.93,
            ),
            border: (15, 20, 30, 0.12),
            shadow_alpha: 0.19,
            is_light: true,
        }
    } else {
        // Rich dark mid-tone / saturated banner -> deep harmoniously tinted dark glass card.
        let base = blend_rgb((28, 31, 38), (sr, sg, sb), 0.28);
        AdaptiveCardStyle {
            fill_top: (
                base.0.saturating_add(4),
                base.1.saturating_add(4),
                base.2.saturating_add(5),
                0.92,
            ),
            fill_bot: (
                base.0.saturating_sub(6),
                base.1.saturating_sub(6),
                base.2.saturating_sub(5),
                0.92,
            ),
            border: (255, 255, 255, 0.14),
            shadow_alpha: 0.30,
            is_light: false,
        }
    }
}

/// Ensures model text colors (`white`, `cyan`, `yellow`, `black`, etc.) remain crisp & legible
/// against both light and dark adaptive card backgrounds while preserving semantic hues.
fn adapt_text_color_for_surface(
    color: (u8, u8, u8, f32),
    is_light_card: bool,
) -> (u8, u8, u8, f32) {
    let (r, g, b, a) = color;
    let luma = rgb_luma(r, g, b);
    let max_c = r.max(g).max(b);
    let min_c = r.min(g).min(b);
    let sat = max_c.saturating_sub(min_c);

    if is_light_card {
        if sat < 30 && luma > 0.52 {
            // Model asked for white/light-gray text over a light screen region -> deep charcoal ink
            return (24, 27, 34, a.max(0.96));
        }
        if luma > 0.46 {
            // Deepen bright accent hues (cyan, yellow, green, orange) so they pop crisply on porcelain
            let scale = (0.44 / luma).clamp(0.32, 0.85);
            let dr = (r as f32 * scale).round().clamp(0.0, 215.0) as u8;
            let dg = (g as f32 * scale).round().clamp(0.0, 185.0) as u8;
            let db = (b as f32 * scale).round().clamp(0.0, 215.0) as u8;
            return (dr, dg, db, a.max(0.96));
        }
        color
    } else {
        if sat < 30 && luma < 0.45 {
            // Model asked for black/dark-gray text on a dark glass card -> crisp luminous white
            return (246, 248, 252, a.max(0.96));
        }
        if luma < 0.42 {
            let lifted = blend_rgb((r, g, b), (240, 245, 255), 0.48);
            return (lifted.0, lifted.1, lifted.2, a.max(0.96));
        }
        color
    }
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
    let ctrl = overlay();
    match msg {
        win32::WM_NCHITTEST => {
            if OVERLAY_FORCE_PASSTHROUGH.load(Ordering::Acquire) {
                return win32::HTTRANSPARENT;
            }
            let sx = (lparam & 0xFFFF) as i16 as f32;
            let sy = ((lparam >> 16) & 0xFFFF) as i16 as f32;
            if let Ok(s) = ctrl.scene.lock() {
                if s.drag_state.is_some()
                    || s.hit_test_point(sx, sy) != OverlayHitResult::None
                {
                    return win32::HTCLIENT;
                }
            }
            win32::HTTRANSPARENT
        }
        win32::WM_MOUSEACTIVATE => win32::MA_NOACTIVATE,
        win32::WM_SETCURSOR => {
            let mut pt = win32::POINT::default();
            win32::GetCursorPos(&mut pt);
            let cursor = if let Ok(s) = ctrl.scene.lock() {
                if s.drag_state.is_some() {
                    win32::IDC_SIZEALL
                } else {
                    match s.hit_test_point(pt.x as f32, pt.y as f32) {
                        OverlayHitResult::Close(_) => win32::IDC_HAND,
                        OverlayHitResult::Body(_) => win32::IDC_SIZEALL,
                        OverlayHitResult::None => win32::IDC_ARROW,
                    }
                }
            } else {
                win32::IDC_ARROW
            };
            win32::SetCursor(win32::LoadCursorW(ptr::null_mut(), cursor));
            1
        }
        win32::WM_MOUSEMOVE => {
            let mut pt = win32::POINT::default();
            win32::GetCursorPos(&mut pt);
            if let Ok(mut s) = ctrl.scene.lock() {
                if !s.tracking_leave {
                    let mut tme = win32::TRACKMOUSEEVENT {
                        cbSize: std::mem::size_of::<win32::TRACKMOUSEEVENT>() as u32,
                        dwFlags: win32::TME_LEAVE,
                        hwndTrack: hwnd,
                        dwHoverTime: 0,
                    };
                    win32::TrackMouseEvent(&mut tme);
                    s.tracking_leave = true;
                }
                if let Some(mut drag) = s.drag_state.take() {
                    let dx = (pt.x - drag.last_x) as f32;
                    let dy = (pt.y - drag.last_y) as f32;
                    drag.last_x = pt.x;
                    drag.last_y = pt.y;
                    drag.moved_dist += dx.hypot(dy);
                    let uids = drag.uids.clone();
                    s.drag_state = Some(drag);
                    s.translate_uids(&uids, dx, dy);
                } else {
                    let hit = s.hit_test_point(pt.x as f32, pt.y as f32);
                    let (next_hover, next_close) = match hit {
                        OverlayHitResult::Close(u) => (Some(u), true),
                        OverlayHitResult::Body(u) => (Some(u), false),
                        OverlayHitResult::None => (None, false),
                    };
                    if s.hovered_uid != next_hover || s.hovered_close != next_close {
                        s.hovered_uid = next_hover;
                        s.hovered_close = next_close;
                        s.revision = s.revision.wrapping_add(1);
                    }
                }
            }
            0
        }
        win32::WM_MOUSELEAVE => {
            if let Ok(mut s) = ctrl.scene.lock() {
                s.tracking_leave = false;
                if s.drag_state.is_none() && (s.hovered_uid.is_some() || s.hovered_close) {
                    s.hovered_uid = None;
                    s.hovered_close = false;
                    s.revision = s.revision.wrapping_add(1);
                }
            }
            0
        }
        win32::WM_LBUTTONDOWN => {
            let mut pt = win32::POINT::default();
            win32::GetCursorPos(&mut pt);
            let mut capture_now = false;
            if let Ok(mut s) = ctrl.scene.lock() {
                match s.hit_test_point(pt.x as f32, pt.y as f32) {
                    OverlayHitResult::Close(uid) => {
                        let uids = s
                            .hit_targets
                            .iter()
                            .find(|h| h.key_uid == uid)
                            .map(|h| h.uids.clone())
                            .unwrap_or_else(|| vec![uid]);
                        s.remove_uids(&uids);
                    }
                    OverlayHitResult::Body(uid) => {
                        if let Some(target) = s.hit_targets.iter().find(|h| h.key_uid == uid).cloned()
                        {
                            s.selected_uid = Some(target.key_uid);
                            s.hovered_uid = Some(target.key_uid);
                            s.hovered_close = false;
                            s.drag_state = Some(OverlayDragState {
                                key_uid: target.key_uid,
                                uids: target.uids,
                                is_label_card: target.is_label_card,
                                has_explicit_bg: target.has_explicit_bg,
                                last_x: pt.x,
                                last_y: pt.y,
                                moved_dist: 0.0,
                            });
                            s.revision = s.revision.wrapping_add(1);
                            capture_now = true;
                        }
                    }
                    OverlayHitResult::None => {
                        if s.selected_uid.is_some() {
                            s.selected_uid = None;
                            s.revision = s.revision.wrapping_add(1);
                        }
                    }
                }
            }
            if capture_now {
                win32::SetCapture(hwnd);
            }
            0
        }
        win32::WM_LBUTTONUP => {
            let finished_drag = if let Ok(mut s) = ctrl.scene.lock() {
                let d = s.drag_state.take();
                if d.is_some() {
                    let rect = d.as_ref().and_then(|dd| {
                        s.hit_targets
                            .iter()
                            .find(|h| h.key_uid == dd.key_uid)
                            .map(|h| h.rect)
                    });
                    s.revision = s.revision.wrapping_add(1);
                    d.map(|dd| (dd, rect))
                } else {
                    None
                }
            } else {
                None
            };
            if let Some((drag, maybe_rect)) = finished_drag {
                win32::ReleaseCapture();
                // If user dragged an adaptive label card onto a different part of the screen,
                // sample the desktop strip just outside the card so its backdrop smoothly re-adapts!
                if drag.is_label_card && !drag.has_explicit_bg && drag.moved_dist > 18.0 {
                    if let Some((rx, ry, rw, rh)) = maybe_rect {
                        let sample_y = if ry > 28.0 {
                            (ry - 18.0) as i32
                        } else {
                            (ry + rh + 8.0) as i32
                        };
                        let sampled = win32::sample_screen_region_rgb(
                            rx as i32,
                            sample_y,
                            (rw as i32).clamp(48, 420),
                            14,
                        );
                        if let Ok(mut s) = ctrl.scene.lock() {
                            s.update_label_sampled_bg(&drag.uids, sampled);
                        }
                    }
                }
            }
            0
        }
        0x0215 /* WM_CAPTURECHANGED */ => {
            if let Ok(mut s) = ctrl.scene.lock() {
                if s.drag_state.take().is_some() {
                    s.revision = s.revision.wrapping_add(1);
                }
            }
            0
        }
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
            hCursor: win32::LoadCursorW(ptr::null_mut(), win32::IDC_ARROW),
            hbrBackground: ptr::null_mut(),
            lpszMenuName: ptr::null(),
            lpszClassName: cls.as_ptr(),
            hIconSm: ptr::null_mut(),
        };
        win32::RegisterClassExW(&wc);

        let scr_w = win32::GetSystemMetrics(win32::SM_CXSCREEN).max(800);
        let scr_h = win32::GetSystemMetrics(win32::SM_CYSCREEN).max(600);
        let title = win32::wide("OpenDive Annotations");
        // Omit static `WS_EX_TRANSPARENT` so `WM_NCHITTEST` selectively catches hover/drag/`×`
        // over rendered annotations while remaining 100% click-through (`HTTRANSPARENT`) everywhere else!
        let hwnd = win32::CreateWindowExW(
            win32::WS_EX_TOPMOST
                | win32::WS_EX_LAYERED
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

            // Gently deselect an annotation when the user clicks anywhere else on their desktop.
            if visible && (win32::GetAsyncKeyState(0x01) as u16 & 0x8000) != 0 {
                let mut cur = win32::POINT::default();
                win32::GetCursorPos(&mut cur);
                if let Ok(mut s) = ctrl.scene.lock() {
                    if s.selected_uid.is_some()
                        && s.drag_state.is_none()
                        && s.hit_test_point(cur.x as f32, cur.y as f32) == OverlayHitResult::None
                    {
                        s.selected_uid = None;
                        s.revision = s.revision.wrapping_add(1);
                    }
                }
            }

            let snapshot = {
                let mut s = ctrl.scene.lock().unwrap();
                let now = Instant::now();
                s.ensure_parallel_vecs(now);
                s.ripples
                    .retain(|r| r.started.elapsed() < Duration::from_millis(320));
                if !s.cua_cursor_live {
                    if let Some(ref cur) = s.cua_cursor {
                        if !cur.pressing
                            && cur.last_updated.elapsed() >= Duration::from_millis(2350)
                        {
                            s.cua_cursor = None;
                            s.revision = s.revision.wrapping_add(1);
                        }
                    }
                } else if let Some(ref mut cur) = s.cua_cursor {
                    // Gently settle dynamic motion tilt back to upright once idle
                    if cur.tilt_deg.abs() > 0.15
                        && cur.last_updated.elapsed() >= Duration::from_millis(120)
                    {
                        cur.tilt_deg *= 0.80;
                        if cur.tilt_deg.abs() <= 0.15 {
                            cur.tilt_deg = 0.0;
                        }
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
                let cursor_animating = s.show_cua_effects
                    && s.cua_cursor.as_ref().is_some_and(|c| {
                        (!s.cua_cursor_live
                            && c.last_updated.elapsed() >= Duration::from_millis(1750))
                            || (s.cua_cursor_live
                                && c.tilt_deg.abs() > 0.15
                                && c.last_updated.elapsed() >= Duration::from_millis(120))
                            || c.last_click_at
                                .is_some_and(|t| t.elapsed() < Duration::from_millis(240))
                    });
                let dragging = s.drag_state.is_some();
                let animating = !s.ripples.is_empty()
                    || s.confirm_ring.is_some()
                    || s.has_active_selection_visual()
                    || s.has_active_primitive_animation()
                    || cursor_animating;
                let empty = !s.enabled || s.is_empty();
                let need_draw = !empty && (animating || dragging || s.revision != last_rev);
                let in_cap = s.in_capture;
                let rev = s.revision;
                let hovered_uid = s.hovered_uid;
                let hovered_close = s.hovered_close;
                let selected_uid = s.selected_uid;
                if need_draw {
                    let timed: Vec<(u64, DrawPrimitive, f32)> = s
                        .primitives
                        .iter()
                        .enumerate()
                        .map(|(i, p)| {
                            let age = s
                                .primitive_times
                                .get(i)
                                .map(|t| now.saturating_duration_since(*t).as_secs_f32())
                                .unwrap_or(1.0);
                            let uid = s.primitive_uids.get(i).copied().unwrap_or((i + 1) as u64);
                            (uid, p.clone(), age)
                        })
                        .collect();
                    let cua_draw = if s.has_active_cua_cursor() {
                        s.cua_cursor.as_ref().and_then(|c| {
                            compute_cua_cursor_draw_params(
                                c,
                                s.cursor_angle_deg,
                                s.cua_cursor_live,
                            )
                        })
                    } else {
                        None
                    };
                    Some((
                        empty,
                        in_cap,
                        rev,
                        animating,
                        dragging,
                        hovered_uid,
                        hovered_close,
                        selected_uid,
                        timed,
                        s.selection_poly.clone(),
                        cua_draw,
                        s.confirm_ring.clone(),
                        s.ripples.clone(),
                    ))
                } else {
                    Some((
                        empty,
                        in_cap,
                        rev,
                        animating,
                        dragging,
                        hovered_uid,
                        hovered_close,
                        selected_uid,
                        Vec::new(),
                        None,
                        None,
                        None,
                        Vec::new(),
                    ))
                }
            };

            let mut sleep_ms = 36u64;
            if let Some((
                empty,
                in_cap,
                rev,
                animating,
                dragging,
                hovered_uid,
                hovered_close,
                selected_uid,
                timed,
                sel_poly,
                rot_cursor,
                ring,
                ripples,
            )) = snapshot
            {
                if dragging {
                    sleep_ms = 10;
                } else if animating || hovered_uid.is_some() {
                    sleep_ms = 16;
                }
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
                        if let Ok(new_targets) = render_overlay_scene_d2d(
                            surf,
                            &timed,
                            hovered_uid,
                            hovered_close,
                            selected_uid,
                            sel_poly.as_ref(),
                            rot_cursor,
                            ring.as_ref(),
                            &ripples,
                        ) {
                            if let Ok(mut s) = ctrl.scene.lock() {
                                s.hit_targets = new_targets;
                            }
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
            std::thread::sleep(Duration::from_millis(sleep_ms));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_overlay_scene_d2d(
    d2d: &mut D2dSurface,
    timed: &[(u64, DrawPrimitive, f32)],
    hovered_uid: Option<u64>,
    hovered_close: bool,
    selected_uid: Option<u64>,
    sel_poly: Option<&(Vec<(f32, f32)>, Instant)>,
    cua_cursor: Option<(f32, f32, f32, f32, f32, bool)>,
    ring: Option<&ConfirmTargetRing>,
    ripples: &[ClickRipple],
) -> Result<Vec<HitTarget>, String> {
    let w = d2d.width() as f32;
    let h = d2d.height() as f32;
    let mut hit_targets: Vec<HitTarget> = Vec::new();
    d2d.begin_draw()?;

    // Pass 1: Background highlighters, frosted platters, and vector highlight shapes
    let mut non_label_items: Vec<(u64, &DrawPrimitive)> = Vec::new();
    for (uid, p, age_s) in timed {
        if matches!(
            p,
            DrawPrimitive::BgPolyline { .. }
                | DrawPrimitive::Platter { .. }
                | DrawPrimitive::Rect { .. }
                | DrawPrimitive::Circle { .. }
                | DrawPrimitive::Arc { .. }
        ) {
            render_non_label_primitive_d2d(d2d, p, *age_s);
            non_label_items.push((*uid, p));
        }
    }

    // Pass 2: Foreground freehand pen..pen7 smooth Catmull-Rom Bezier strokes
    for (uid, p, age_s) in timed {
        if matches!(p, DrawPrimitive::Polyline { .. }) {
            render_non_label_primitive_d2d(d2d, p, *age_s);
            non_label_items.push((*uid, p));
        }
    }

    // Group spatially overlapping / adjacent shapes & pen strokes into unified draggable clusters
    // so co-located circles, rectangles, squares, and multi-stroke pen drawings move & close together!
    hit_targets.extend(group_non_label_primitives_into_targets(
        &non_label_items,
        w,
        h,
    ));

    // Pass 3: Official `RasterInkLabelWindows` grouped labels (left-anchored, adaptive backdrop, per-char reveal)
    let mut labels: Vec<LabelCardItem<'_>> = Vec::new();
    for (uid, p, age_s) in timed {
        if let DrawPrimitive::Label {
            x,
            y,
            text,
            color,
            size,
            emphasized,
            bg,
            sampled_bg,
            ..
        } = p
        {
            labels.push(LabelCardItem {
                uid: *uid,
                age_s: *age_s,
                x: *x,
                y: *y,
                text: text.as_str(),
                color: *color,
                size: *size,
                emphasized: *emphasized,
                bg: *bg,
                sampled_bg: *sampled_bg,
            });
        }
    }
    for card in group_labels_into_cards(&labels) {
        if let Some(target) = render_label_card_d2d(d2d, w, h, &card) {
            hit_targets.push(target);
        }
    }

    // Pass 3.5: Interactive hover / selection ring + official `20×20` circular `×` close badge
    for target in &hit_targets {
        let is_selected = selected_uid == Some(target.key_uid);
        let is_hovered = hovered_uid == Some(target.key_uid);
        if is_selected || is_hovered {
            render_annotation_interaction_chrome(
                d2d,
                target,
                is_selected,
                is_hovered && hovered_close,
            );
        }
    }

    // Pass 4: Selection lasso outline (smooth Direct2D stroke fading gently over 1.6s)
    if let Some((ref poly, ts)) = sel_poly {
        let fade = (1.0 - ts.elapsed().as_secs_f32() / 1.6).clamp(0.0, 1.0);
        d2d.draw_smooth_ink_stroke(poly, ColorF::rgba(146, 199, 249, 0.85 * fade), 2.2, 1.0);
    }

    // Pass 5: Native-grade branded Skydive CUA pointer (`CURSOR_PATH`) following AI mouse motion/clicks
    if let Some((cx, cy, deg, alpha, press_scale, pressing)) = cua_cursor {
        d2d.draw_official_cua_pointer(cx, cy, 29.0, deg, alpha, press_scale, pressing);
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

    d2d.end_draw()?;
    Ok(hit_targets)
}

const NON_LABEL_GROUP_PROXIMITY_PX: f32 = 18.0;

/// Groups overlapping or spatially adjacent non-label annotations (circles, squares, rectangles,
/// arcs, platters, and freehand pen/highlighter strokes) into connected components so shapes drawn
/// at the same spot can be selected, dragged, and dismissed (`×`) together as one cohesive unit.
/// Giant backdrop frames (`>= 65%` of screen area) stay standalone so they never swallow unrelated
/// annotations across opposite corners of the display.
fn group_non_label_primitives_into_targets(
    items: &[(u64, &DrawPrimitive)],
    screen_w: f32,
    screen_h: f32,
) -> Vec<HitTarget> {
    struct Entry<'a> {
        uid: u64,
        prim: &'a DrawPrimitive,
        bounds: (f32, f32, f32, f32),
        is_backdrop: bool,
    }
    let screen_area = (screen_w * screen_h).max(1.0);
    let mut entries: Vec<Entry<'_>> = Vec::with_capacity(items.len());
    for &(uid, prim) in items {
        let (x0, y0, x1, y1) = prim.bounds();
        if !x0.is_finite() || !y0.is_finite() || !x1.is_finite() || !y1.is_finite() {
            continue;
        }
        let area = (x1 - x0).max(0.0) * (y1 - y0).max(0.0);
        entries.push(Entry {
            uid,
            prim,
            bounds: (x0, y0, x1, y1),
            is_backdrop: area >= screen_area * 0.65,
        });
    }
    let n = entries.len();
    if n == 0 {
        return Vec::new();
    }

    let mut parent: Vec<usize> = (0..n).collect();
    fn find(parent: &mut [usize], mut x: usize) -> usize {
        while parent[x] != x {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        x
    }
    let rects_close = |a: (f32, f32, f32, f32), b: (f32, f32, f32, f32), gap: f32| -> bool {
        a.0 - gap <= b.2 && a.2 + gap >= b.0 && a.1 - gap <= b.3 && a.3 + gap >= b.1
    };

    for i in 0..n {
        if entries[i].is_backdrop {
            continue;
        }
        for j in (i + 1)..n {
            if entries[j].is_backdrop {
                continue;
            }
            if rects_close(entries[i].bounds, entries[j].bounds, NON_LABEL_GROUP_PROXIMITY_PX) {
                let ri = find(&mut parent, i);
                let rj = find(&mut parent, j);
                if ri != rj {
                    parent[rj] = ri;
                }
            }
        }
    }

    let mut groups: Vec<(usize, Vec<usize>)> = Vec::new();
    for i in 0..n {
        let r = find(&mut parent, i);
        if let Some((_, members)) = groups.iter_mut().find(|(root, _)| *root == r) {
            members.push(i);
        } else {
            groups.push((r, vec![i]));
        }
    }

    let mut out = Vec::with_capacity(groups.len());
    for (_, members) in groups {
        let mut x0 = f32::INFINITY;
        let mut y0 = f32::INFINITY;
        let mut x1 = f32::NEG_INFINITY;
        let mut y1 = f32::NEG_INFINITY;
        let mut uids = Vec::with_capacity(members.len());
        let mut key_uid = u64::MAX;
        let mut is_light_chrome = false;
        let mut is_backdrop = false;
        let mut pad = 4.0f32;
        for idx in members {
            let e = &entries[idx];
            x0 = x0.min(e.bounds.0);
            y0 = y0.min(e.bounds.1);
            x1 = x1.max(e.bounds.2);
            y1 = y1.max(e.bounds.3);
            uids.push(e.uid);
            key_uid = key_uid.min(e.uid);
            if e.is_backdrop {
                is_backdrop = true;
            }
            if !matches!(e.prim, DrawPrimitive::Platter { .. } | DrawPrimitive::Rect { .. }) {
                pad = pad.max(10.0);
            }
            if let DrawPrimitive::Platter { tint, .. } = e.prim {
                if rgb_luma(tint.0, tint.1, tint.2) > 0.60 {
                    is_light_chrome = true;
                }
            }
        }
        if uids.len() > 1 {
            pad = pad.max(8.0);
        }
        let rx = (x0 - pad).clamp(4.0, (screen_w - 28.0).max(4.0));
        let ry = (y0 - pad).clamp(4.0, (screen_h - 28.0).max(4.0));
        let rw = ((x1 - x0) + pad * 2.0).max(28.0);
        let rh = ((y1 - y0) + pad * 2.0).max(28.0);
        let close_r = 10.5f32;
        let close_cx =
            (rx + rw - 2.0).clamp(close_r + 4.0, (screen_w - close_r - 4.0).max(close_r + 4.0));
        let close_cy =
            (ry + 2.0).clamp(close_r + 4.0, (screen_h - close_r - 4.0).max(close_r + 4.0));
        out.push(HitTarget {
            key_uid,
            uids,
            rect: (rx, ry, rw, rh),
            close_cx,
            close_cy,
            close_r,
            is_light_chrome,
            is_label_card: false,
            has_explicit_bg: false,
            is_backdrop,
        });
    }
    out
}

/// Geometry check for large (`> 240px`) unhovered non-label primitives: returns `true` when
/// `(px, py)` touches a painted stroke, border, or filled surface (Tier 1 draggable) and `false`
/// in empty hollow interiors (Tier 2 passthrough so AI can drag desktop UI inside large frames).
fn primitive_ai_drag_hit(prim: &DrawPrimitive, px: f32, py: f32) -> bool {
    match prim {
        DrawPrimitive::Label { .. } => true,
        DrawPrimitive::Platter { x1, y1, x2, y2, .. } => {
            px >= x1 - 6.0 && px <= x2 + 6.0 && py >= y1 - 6.0 && py <= y2 + 6.0
        }
        DrawPrimitive::Polyline { points, width, .. }
        | DrawPrimitive::BgPolyline { points, width, .. } => {
            let tol = (width * 0.5 + 14.0).max(16.0);
            point_to_polyline_dist(px, py, points) <= tol
        }
        DrawPrimitive::Rect {
            x1,
            y1,
            x2,
            y2,
            fill,
            width,
            ..
        } => {
            if fill.is_some() {
                return px >= x1 - 6.0 && px <= x2 + 6.0 && py >= y1 - 6.0 && py <= y2 + 6.0;
            }
            let tol = (width * 0.5 + 14.0).max(16.0);
            let near_x = px >= x1 - tol && px <= x2 + tol;
            let near_y = py >= y1 - tol && py <= y2 + tol;
            let on_edge = (near_y && ((px - x1).abs() <= tol || (px - x2).abs() <= tol))
                || (near_x && ((py - y1).abs() <= tol || (py - y2).abs() <= tol));
            if on_edge {
                return true;
            }
            (x2 - x1) <= 240.0 && (y2 - y1) <= 240.0 && px >= *x1 && px <= *x2 && py >= *y1 && py <= *y2
        }
        DrawPrimitive::Circle {
            cx,
            cy,
            r,
            fill,
            width,
            ..
        } => {
            let d = (px - cx).hypot(py - cy);
            if fill.is_some() {
                return d <= r + 10.0;
            }
            let tol = (width * 0.5 + 14.0).max(16.0);
            (d - r).abs() <= tol || (*r <= 120.0 && d <= r + 10.0)
        }
        DrawPrimitive::Arc {
            cx,
            cy,
            r,
            width,
            ..
        } => {
            let d = (px - cx).hypot(py - cy);
            let tol = (width * 0.5 + 14.0).max(16.0);
            (d - r).abs() <= tol || (*r <= 120.0 && d <= r + 10.0)
        }
    }
}

fn render_annotation_interaction_chrome(
    d2d: &D2dSurface,
    target: &HitTarget,
    is_selected: bool,
    close_hovered: bool,
) {
    let (rx, ry, rw, rh) = target.rect;
    let radius = (if target.is_label_card { 13.0f32 } else { 10.0f32 }).min(rh * 0.45);
    // For hollow shapes and pen strokes, paint a faint translucent interior grab surface while
    // hovered/selected so `UpdateLayeredWindow` (`ULW_ALPHA`) keeps alpha > 0 across the entire
    // bounding box — clicking anywhere inside the frame grabs & drags smoothly without falling through!
    if !target.is_label_card {
        let grab_alpha = if is_selected { 0.085 } else { 0.045 };
        d2d.fill_rounded_rect(
            rx,
            ry,
            rw,
            rh,
            radius,
            ColorF::rgba(146, 199, 249, grab_alpha),
        );
    }
    if is_selected {
        d2d.draw_rounded_rect(
            rx - 2.5,
            ry - 2.5,
            rw + 5.0,
            rh + 5.0,
            radius + 2.0,
            ColorF::rgba(146, 199, 249, 0.20),
            4.5,
        );
        d2d.draw_rounded_rect(
            rx - 1.5,
            ry - 1.5,
            rw + 3.0,
            rh + 3.0,
            radius + 1.0,
            ColorF::rgba(146, 199, 249, 0.92),
            1.7,
        );
    } else {
        let hover_stroke = if target.is_light_chrome {
            ColorF::rgba(28, 100, 210, 0.48)
        } else {
            ColorF::rgba(146, 199, 249, 0.56)
        };
        d2d.draw_rounded_rect(
            rx - 1.5,
            ry - 1.5,
            rw + 3.0,
            rh + 3.0,
            radius + 1.0,
            hover_stroke,
            1.3,
        );
    }

    // Official Skydive-style circular `×` close button at top-right corner
    let cx = target.close_cx;
    let cy = target.close_cy;
    let cr = target.close_r;
    d2d.draw_soft_shadow_rounded_rect(
        cx - cr,
        cy - cr,
        cr * 2.0,
        cr * 2.0,
        cr,
        2.0,
        5.5,
        (0, 0, 0),
        0.28,
    );
    let (bg_col, border_col, x_col) = if close_hovered {
        (
            ColorF::rgba(229, 72, 88, 0.96),
            ColorF::rgba(255, 255, 255, 0.28),
            ColorF::rgba(255, 255, 255, 1.0),
        )
    } else if target.is_light_chrome {
        (
            ColorF::rgba(255, 255, 255, 0.97),
            ColorF::rgba(15, 20, 30, 0.16),
            ColorF::rgba(36, 40, 48, 0.92),
        )
    } else {
        (
            ColorF::rgba(48, 50, 56, 0.96),
            ColorF::rgba(255, 255, 255, 0.22),
            ColorF::rgba(246, 248, 252, 0.95),
        )
    };
    d2d.fill_circle(cx, cy, cr, bg_col);
    d2d.draw_circle(cx, cy, cr - 0.5, border_col, 1.0);
    let xr = 3.6;
    d2d.draw_line(cx - xr, cy - xr, cx + xr, cy + xr, x_col, 1.55);
    d2d.draw_line(cx + xr, cy - xr, cx - xr, cy + xr, x_col, 1.55);
}

fn render_non_label_primitive_d2d(d2d: &D2dSurface, prim: &DrawPrimitive, age_s: f32) {
    let (enter_a, enter_s) = spring_entrance(age_s);
    // Imperceptible `alpha >= 2/255` hit-catch halo along thin strokes & hollow borders so Windows
    // per-pixel `UpdateLayeredWindow` hit-testing ALWAYS wakes `WM_NCHITTEST` within ~10px of any
    // freehand pen stroke, circle edge, arc, or hollow box without blocking clicks in hollow centers!
    let hit_halo_col = ColorF::rgba(255, 255, 255, 0.008);
    match prim {
        DrawPrimitive::BgPolyline {
            points,
            stroke,
            width,
            ..
        } => {
            let prog = stroke_playback_progress(points, age_s);
            d2d.draw_smooth_ink_stroke(points, hit_halo_col, (*width + 18.0).max(24.0), prog);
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
            arrowhead,
            ..
        } => {
            let prog = stroke_playback_progress(points, age_s);
            d2d.draw_smooth_ink_stroke(points, hit_halo_col, (*width + 20.0).max(24.0), prog);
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
            if *arrowhead && points.len() >= 2 && prog >= 0.72 {
                let tail = points[points.len() - 2];
                let tip = points[points.len() - 1];
                let t = ((prog - 0.72) / 0.28).clamp(0.0, 1.0);
                let head_k = 1.0 - (1.0 - t).powi(3);
                d2d.draw_arrowhead(
                    (tail.0, tail.1 + 1.4),
                    (tip.0, tip.1 + 1.4),
                    ColorF::rgba(0, 0, 0, 0.22 * stroke.3 * head_k),
                    *width + 1.2,
                    head_k,
                );
                d2d.draw_arrowhead(
                    tail,
                    tip,
                    ColorF::rgba(stroke.0, stroke.1, stroke.2, stroke.3 * head_k),
                    *width,
                    head_k,
                );
            }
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
            if fill.is_none() {
                d2d.draw_rounded_rect(rx, ry, pw, ph, *radius, hit_halo_col, (*width + 20.0).max(24.0));
            }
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
            if fill.is_none() {
                d2d.draw_circle(*cx, *cy, rr, hit_halo_col, (*width + 20.0).max(24.0));
            }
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
            d2d.draw_arc(*cx, *cy, rr, s0, sweep, hit_halo_col, (*width + 20.0).max(24.0));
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
/// - Adaptive frosted backdrop tinted harmoniously to the underlying screen region's color/luminance
///   with automatic text contrast adaptation (crisp dark ink on light screen regions, luminous ink on dark)
/// - Character-by-character pop-in reveal for short and long replies (`revealed_text_prefix`)
/// - Returns its exact `HitTarget` for hover, drag, select, and `×` dismissal.
fn render_label_card_d2d(
    d2d: &D2dSurface,
    screen_w: f32,
    screen_h: f32,
    card: &[LabelCardItem<'_>],
) -> Option<HitTarget> {
    let first = card.first()?;
    let (enter_a, _enter_s) = spring_entrance(first.age_s);
    let size = first.size;
    // Matches official `Skydive.exe` (`RasterInkLabelWindows`: 500 Medium normal, 700 Bold emphasized)
    let weight = if first.emphasized { 700u32 } else { 500u32 };
    let max_text_w = (screen_w * 0.42).clamp(280.0, (screen_w - 64.0).max(280.0));
    let pad_x = (size * 0.56).clamp(12.0, 18.0);
    let pad_y = (size * 0.36).clamp(7.0, 12.0);
    let line_gap = (size * 0.22).clamp(4.0, 10.0);

    let style = resolve_adaptive_label_style(first.bg, first.sampled_bg);

    // Measure both full text (for stable right-edge clamping) and currently revealed prefix
    // (so the frosted pill grows smoothly rightward with a trailing typing dot as each character pops out!).
    let dot_r = (size * 0.21).clamp(3.0, 5.4);
    let mut measured: Vec<(&LabelCardItem<'_>, &str, f32, f32, bool, Option<(f32, f32)>)> =
        Vec::with_capacity(card.len());
    let mut full_content_w = 24.0f32;
    let mut visible_content_w = 20.0f32;
    let mut total_text_h = 0.0f32;

    for (idx, item) in card.iter().enumerate() {
        let vis_text = revealed_text_prefix(item.text, item.age_s);
        let dot_state = label_typing_dot_state(item.text, item.age_s);
        let full_single =
            d2d.measure_text(item.text, size, weight, max_text_w * 2.0, size * 2.0, false);
        let (full_w, wrapped) = if full_single.width > max_text_w {
            (max_text_w, true)
        } else {
            (full_single.width.max(18.0), false)
        };
        full_content_w = full_content_w.max(full_w);

        let vis_m = if wrapped {
            let wm = d2d.measure_text(vis_text, size, weight, max_text_w, screen_h * 0.4, true);
            (wm.width.clamp(18.0, max_text_w), wm.height.max(size * 1.28))
        } else {
            let sm = d2d.measure_text(vis_text, size, weight, max_text_w * 2.0, size * 2.0, false);
            (sm.width.max(16.0), sm.height.max(size * 1.25))
        };
        let extra_dot_w = if dot_state.is_some() && !wrapped {
            dot_r * 2.0 + 7.5
        } else {
            0.0
        };
        visible_content_w = visible_content_w.max(vis_m.0 + extra_dot_w);
        if idx > 0 {
            total_text_h += line_gap;
        }
        total_text_h += vis_m.1;
        measured.push((item, vis_text, vis_m.0, vis_m.1, wrapped, dot_state));
    }

    let full_bw = full_content_w + pad_x * 2.0;
    let bw = visible_content_w + pad_x * 2.0;
    let bh = total_text_h + pad_y * 2.0;
    // Clamp using `full_bw` so left edge NEVER jumps leftward near the right edge while typing!
    let bx = (first.x - pad_x).clamp(20.0, (screen_w - full_bw - 20.0).max(20.0));
    let lift_y = (1.0 - enter_a) * 3.5;
    let by = if card.len() == 1 {
        (first.y - bh * 0.5).clamp(20.0, (screen_h - bh - 20.0).max(20.0)) + lift_y
    } else {
        (first.y - pad_y - size * 0.55).clamp(20.0, (screen_h - bh - 20.0).max(20.0)) + lift_y
    };

    let radius = (size * 0.44).clamp(9.0, 14.0).min(bh * 0.46);
    d2d.draw_soft_shadow_rounded_rect(
        bx,
        by,
        bw,
        bh,
        radius,
        3.0,
        9.5,
        (0, 0, 0),
        style.shadow_alpha * enter_a,
    );
    d2d.fill_rounded_rect_linear_gradient(
        bx,
        by,
        bw,
        bh,
        radius,
        Point2F { x: 0.0, y: by },
        Point2F { x: 0.0, y: by + bh },
        &[
            GradientStop {
                position: 0.0,
                color: ColorF::rgba(
                    style.fill_top.0,
                    style.fill_top.1,
                    style.fill_top.2,
                    style.fill_top.3 * enter_a,
                ),
            },
            GradientStop {
                position: 1.0,
                color: ColorF::rgba(
                    style.fill_bot.0,
                    style.fill_bot.1,
                    style.fill_bot.2,
                    style.fill_bot.3 * enter_a,
                ),
            },
        ],
    );
    d2d.draw_rounded_rect(
        bx + 0.5,
        by + 0.5,
        bw - 1.0,
        bh - 1.0,
        (radius - 0.5).max(0.0),
        ColorF::rgba(
            style.border.0,
            style.border.1,
            style.border.2,
            style.border.3 * enter_a,
        ),
        1.0,
    );

    let active_dot_idx = measured
        .iter()
        .rposition(|(_, _, _, _, _, ds)| ds.is_some());
    let mut cur_y = by + pad_y;
    for (idx, (item, vis_text, lw, lh, wrapped, dot_state)) in measured.into_iter().enumerate() {
        let tx = bx + pad_x;
        let tw = visible_content_w + 6.0;
        let th = lh + 4.0;
        let txt_col = adapt_text_color_for_surface(item.color, style.is_light);
        let line_alpha = spring_entrance(item.age_s).0;
        d2d.draw_text(
            vis_text,
            tx,
            cur_y,
            tw,
            th,
            size,
            weight,
            ColorF::rgba(txt_col.0, txt_col.1, txt_col.2, txt_col.3 * line_alpha),
            TextAlign::Leading,
            ParagraphAlign::Near,
            wrapped,
            false,
        );
        // Native Skydive/OpenAI character-by-character trailing ink dot (`●`) during reveal
        if active_dot_idx == Some(idx) {
            if let Some((dot_a, dot_scale)) = dot_state {
                let r = (dot_r * dot_scale).max(1.8);
                let dot_cx = if !wrapped {
                    (tx + lw + r + 3.5).min(bx + bw - pad_x * 0.55 - r)
                } else {
                    (tx + lw + r + 3.0).min(bx + bw - pad_x * 0.55 - r)
                };
                let dot_cy = if !wrapped {
                    cur_y + lh * 0.52
                } else {
                    cur_y + lh - (size * 0.56).min(lh * 0.5)
                };
                let dot_col = ColorF::rgba(
                    txt_col.0,
                    txt_col.1,
                    txt_col.2,
                    (txt_col.3 * dot_a * line_alpha).clamp(0.0, 1.0),
                );
                d2d.fill_circle(dot_cx, dot_cy, r, dot_col);
            }
        }
        cur_y += lh + line_gap;
    }

    let close_r = 10.5f32;
    let close_cx = (bx + bw - 2.0).clamp(close_r + 4.0, (screen_w - close_r - 4.0).max(close_r + 4.0));
    let close_cy = (by + 2.0).clamp(close_r + 4.0, (screen_h - close_r - 4.0).max(close_r + 4.0));
    Some(HitTarget {
        key_uid: first.uid,
        uids: card.iter().map(|c| c.uid).collect(),
        rect: (bx, by, bw, bh),
        close_cx,
        close_cy,
        close_r,
        is_light_chrome: style.is_light,
        is_label_card: true,
        has_explicit_bg: first.bg.is_some(),
        is_backdrop: false,
    })
}

/// Renders a standalone 1280×720 showcase PNG of all official Skydive annotation primitives:
/// adaptive screen-content label backdrops (light/dark/tinted), interactive selected & hovered `×`
/// dismiss chrome, smooth Catmull-Rom `pen` strokes, `bg` highlighter, `box`, `platter`,
/// rotated `CUACursor`, and `ClickPausePill` confirm reticle for visual inspection.
pub fn save_overlay_preview_png(path: &str, theme: &str) -> Result<(), String> {
    let w = 1280i32;
    let h = 720i32;
    let mut surf = D2dSurface::new(w, h)?;
    let ctrl = OverlayController::new();
    let is_light_bg = theme == "light";
    let sim_sample = if is_light_bg {
        Some((244, 246, 250, 0.96))
    } else {
        Some((28, 34, 46, 0.13))
    };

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
    // 2. Highlight box + smooth Catmull-Rom pen circle
    ctrl.apply_command_to_scene(
        &json!({"type":"box","x1":660,"y1":115,"x2":1080,"y2":245,"color":"blue","width":3.0,"radius":12.0}),
        Some("b_1"), w, h, 0, 0, w, h,
    );
    ctrl.apply_command_to_scene(
        &json!({"type":"computer.ink","tool":"pen","color":"orange","size":5.0,"points":["710,335","760,310","840,308","915,328","925,365","875,392","775,395","712,370","710,335"]}),
        Some("pen_1"), w, h, 0, 0, w, h,
    );
    // 3. Adaptive multi-line `text1` card (no explicit `bg on`, adapts to sampled screen color + selected `×` chrome!)
    ctrl.apply_command_to_scene(
        &json!({"type":"computer.ink","tool":"text1","color":"cyan","size":22.0,"points":["110,505"],"text":"自适应背景卡片 · 跟随屏幕颜色切换浅/深磨砂"}),
        Some("t_1"), w, h, 0, 0, w, h,
    );
    ctrl.apply_command_to_scene(
        &json!({"type":"computer.ink","tool":"text1","color":"white","size":22.0,"points":["110,539"],"text":"支持逐字跳出、点击选中、自由拖动，以及右上角 × 单独关闭"}),
        Some("t_2"), w, h, 0, 0, w, h,
    );
    // 4. Short single-line adaptive reply (shows hover `×` chrome)
    ctrl.apply_command_to_scene(
        &json!({"type":"computer.ink","tool":"text1","color":"white","size":22.0,"points":["115,174"],"text":"你好！已根据当前区域颜色自动适配背景"}),
        Some("t_3"), w, h, 0, 0, w, h,
    );
    ctrl.apply_command_to_scene(
        &json!({"type":"computer.ink","tool":"text1","color":"white","size":20.0,"points":["108,298"],"text":"Platter 磨砂背板 · 支持平滑圆角与柔和投影"}),
        Some("t_4"), w, h, 0, 0, w, h,
    );

    let (timed, sel_uid, hov_uid) = {
        let mut s = ctrl.scene.lock().unwrap();
        let now = Instant::now();
        s.ensure_parallel_vecs(now);
        for p in &mut s.primitives {
            if let DrawPrimitive::Label { sampled_bg, id, .. } = p {
                if id.as_deref() == Some("t_4") {
                    *sampled_bg = Some((36, 38, 44, 0.14));
                } else {
                    *sampled_bg = sim_sample;
                }
            }
        }
        let sel = s
            .primitives
            .iter()
            .zip(s.primitive_uids.iter())
            .find(|(p, _)| p.id() == Some("t_1"))
            .map(|(_, &u)| u);
        let hov = s
            .primitives
            .iter()
            .zip(s.primitive_uids.iter())
            .find(|(p, _)| p.id() == Some("b_1"))
            .map(|(_, &u)| u);
        let t: Vec<(u64, DrawPrimitive, f32)> = s
            .primitives
            .iter()
            .zip(s.primitive_uids.iter())
            .map(|(p, &u)| (u, p.clone(), 2.0))
            .collect();
        (t, sel, hov)
    };
    let ring = ConfirmTargetRing {
        screen_x: 870.0,
        screen_y: 525.0,
        label: "确认点击「保存并重命名」".to_string(),
        started: Instant::now() - Duration::from_millis(800),
        duration_ms: 3000,
        critical: false,
    };
    let _ = render_overlay_scene_d2d(
        &mut surf,
        &timed,
        hov_uid,
        true,
        sel_uid,
        None,
        Some((995.0, 355.0, 15.0, 1.0, 1.0, false)),
        Some(&ring),
        &[],
    )?;
    let bg = if is_light_bg {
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
                uid: 1,
                age_s: 1.0,
                x: 490.0,
                y: 575.0,
                text: "第一行",
                color: (255, 255, 255, 0.96),
                size: 24.0,
                emphasized: false,
                bg: Some((18, 22, 28, 0.90)),
                sampled_bg: None,
            },
            LabelCardItem {
                uid: 2,
                age_s: 1.0,
                x: 490.0,
                y: 605.0,
                text: "第二行",
                color: (255, 255, 255, 0.96),
                size: 24.0,
                emphasized: false,
                bg: Some((18, 22, 28, 0.90)),
                sampled_bg: None,
            },
            LabelCardItem {
                uid: 3,
                age_s: 1.0,
                x: 900.0,
                y: 120.0,
                text: "远处单独标签",
                color: (255, 255, 255, 0.96),
                size: 24.0,
                emphasized: false,
                bg: Some((18, 22, 28, 0.90)),
                sampled_bg: None,
            },
        ];
        let cards = group_labels_into_cards(&items);
        assert_eq!(cards.len(), 2);
        assert_eq!(cards[0].len(), 2);
        assert_eq!(cards[1].len(), 1);
    }

    #[test]
    fn short_reply_reveals_character_by_character() {
        let msg = "请说第四点";
        let p0 = revealed_text_prefix(msg, 0.0);
        let p1 = revealed_text_prefix(msg, 0.06);
        let p2 = revealed_text_prefix(msg, 0.14);
        let pf = revealed_text_prefix(msg, 1.0);
        assert_eq!(p0, "请");
        assert!(p1.chars().count() >= 2 && p1.chars().count() < msg.chars().count());
        assert!(p2.chars().count() >= p1.chars().count());
        assert_eq!(pf, msg);
    }

    #[test]
    fn adaptive_backdrop_switches_for_light_and_dark_screen_content() {
        let light_style = resolve_adaptive_label_style(None, Some((248, 246, 240, 0.96)));
        assert!(light_style.is_light);
        let white_on_light = adapt_text_color_for_surface((255, 255, 255, 0.96), light_style.is_light);
        assert!(rgb_luma(white_on_light.0, white_on_light.1, white_on_light.2) < 0.20);
        let cyan_on_light = adapt_text_color_for_surface((56, 189, 248, 0.96), light_style.is_light);
        assert!(rgb_luma(cyan_on_light.0, cyan_on_light.1, cyan_on_light.2) < 0.50);

        let dark_style = resolve_adaptive_label_style(None, Some((24, 28, 38, 0.11)));
        assert!(!dark_style.is_light);
        let black_on_dark = adapt_text_color_for_surface((15, 15, 15, 0.96), dark_style.is_light);
        assert!(rgb_luma(black_on_dark.0, black_on_dark.1, black_on_dark.2) > 0.85);
    }

    #[test]
    fn interactive_annotation_drag_and_close_button_work() {
        let ctrl = OverlayController::new();
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"text1","color":"white","size":22.0,"points":["200,200"],"text":"第一行"}),
            Some("l1"), 1280, 720, 0, 0, 1280, 720,
        );
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"text1","color":"white","size":22.0,"points":["200,232"],"text":"第二行"}),
            Some("l2"), 1280, 720, 0, 0, 1280, 720,
        );
        ctrl.apply_command_to_scene(
            &json!({"type":"box","x1":600,"y1":100,"x2":800,"y2":220,"color":"blue","width":3.0}),
            Some("b1"), 1280, 720, 0, 0, 1280, 720,
        );

        let mut surf = D2dSurface::new(1280, 720).expect("d2d");
        let timed: Vec<(u64, DrawPrimitive, f32)> = {
            let mut s = ctrl.scene.lock().unwrap();
            let now = Instant::now();
            s.ensure_parallel_vecs(now);
            s.primitives
                .iter()
                .zip(s.primitive_uids.iter())
                .map(|(p, &u)| (u, p.clone(), 2.0))
                .collect()
        };
        let targets = render_overlay_scene_d2d(&mut surf, &timed, None, false, None, None, None, None, &[])
            .expect("render");
        assert_eq!(targets.len(), 2); // 1 box + 1 merged 2-line label card
        let card_target = targets.iter().find(|t| t.is_label_card).unwrap().clone();
        assert_eq!(card_target.uids.len(), 2);

        {
            let mut s = ctrl.scene.lock().unwrap();
            s.hit_targets = targets;
            // Hit body of card -> returns card key_uid
            let hit_body = s.hit_test_point(card_target.rect.0 + 24.0, card_target.rect.1 + 16.0);
            assert_eq!(hit_body, OverlayHitResult::Body(card_target.key_uid));
            // Hover card -> close button becomes hit-testable!
            s.hovered_uid = Some(card_target.key_uid);
            let hit_close = s.hit_test_point(card_target.close_cx, card_target.close_cy);
            assert_eq!(hit_close, OverlayHitResult::Close(card_target.key_uid));
            // Drag translates BOTH lines of the card together
            assert!(s.translate_uids(&card_target.uids, 80.0, -40.0));
            match (&s.primitives[0], &s.primitives[1]) {
                (DrawPrimitive::Label { x: x1, y: y1, .. }, DrawPrimitive::Label { x: x2, y: y2, .. }) => {
                    assert!((*x1 - 280.0).abs() < 0.1 && (*y1 - 160.0).abs() < 0.1);
                    assert!((*x2 - 280.0).abs() < 0.1 && (*y2 - 192.0).abs() < 0.1);
                }
                _ => panic!("expected 2 labels"),
            }
            // Clicking `×` removes BOTH lines of the card while preserving the blue box!
            assert!(s.remove_uids(&card_target.uids));
            assert_eq!(s.primitives.len(), 1);
            assert!(matches!(s.primitives[0], DrawPrimitive::Rect { .. }));
        }
    }

    #[test]
    fn single_pen_stroke_has_nonzero_hit_halo_and_drags_cleanly() {
        let ctrl = OverlayController::new();
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"pen","color":"orange","size":3.0,"points":["200,200","360,200"]}),
            Some("pen_single"), 1280, 720, 0, 0, 1280, 720,
        );
        let mut surf = D2dSurface::new(1280, 720).expect("d2d");
        let timed: Vec<(u64, DrawPrimitive, f32)> = {
            let mut s = ctrl.scene.lock().unwrap();
            s.ensure_parallel_vecs(Instant::now());
            s.primitives
                .iter()
                .zip(s.primitive_uids.iter())
                .map(|(p, &u)| (u, p.clone(), 2.0))
                .collect()
        };
        let targets = render_overlay_scene_d2d(&mut surf, &timed, None, false, None, None, None, None, &[])
            .expect("render");
        assert_eq!(targets.len(), 1);
        let t = &targets[0];
        assert_eq!(t.uids.len(), 1);

        // Verify layered-window hit halo has alpha >= 1 at y=208 (8px off a 3px stroke!)
        let px = surf.pixels()[208 * 1280 + 280];
        let alpha = (px >> 24) & 0xFF;
        assert!(
            alpha >= 1,
            "expected nonzero layered-window hit-catch alpha 8px off pen stroke, got {}",
            alpha
        );

        let mut s = ctrl.scene.lock().unwrap();
        s.hit_targets = targets.clone();
        assert_eq!(s.hit_test_point(280.0, 208.0), OverlayHitResult::Body(t.key_uid));
        assert!(s.translate_uids(&t.uids, 55.0, -30.0));
        match &s.primitives[0] {
            DrawPrimitive::Polyline { points, .. } => {
                assert!((points[0].0 - 255.0).abs() < 0.1 && (points[0].1 - 170.0).abs() < 0.1);
                assert!((points[1].0 - 415.0).abs() < 0.1 && (points[1].1 - 170.0).abs() < 0.1);
            }
            other => panic!("expected polyline, got {:?}", other),
        }
    }

    #[test]
    fn overlapping_shapes_and_strokes_move_and_close_as_one_group() {
        let ctrl = OverlayController::new();
        // 3 co-located shapes: circle + square + rectangle at ~(300, 300)
        ctrl.apply_command_to_scene(
            &json!({"type":"circle","cx":300,"cy":300,"r":48,"color":"cyan","width":3.0}),
            Some("c1"), 1280, 720, 0, 0, 1280, 720,
        );
        ctrl.apply_command_to_scene(
            &json!({"type":"box","x1":260,"y1":260,"x2":340,"y2":340,"color":"yellow","width":3.0}),
            Some("sq1"), 1280, 720, 0, 0, 1280, 720,
        );
        ctrl.apply_command_to_scene(
            &json!({"type":"rect","x1":240,"y1":280,"x2":380,"y2":350,"color":"orange","width":3.0}),
            Some("rc1"), 1280, 720, 0, 0, 1280, 720,
        );
        // Plus one unrelated distant circle at (950, 500)
        ctrl.apply_command_to_scene(
            &json!({"type":"circle","cx":950,"cy":500,"r":30,"color":"green","width":3.0}),
            Some("c_far"), 1280, 720, 0, 0, 1280, 720,
        );

        let mut surf = D2dSurface::new(1280, 720).expect("d2d");
        let timed: Vec<(u64, DrawPrimitive, f32)> = {
            let mut s = ctrl.scene.lock().unwrap();
            s.ensure_parallel_vecs(Instant::now());
            s.primitives
                .iter()
                .zip(s.primitive_uids.iter())
                .map(|(p, &u)| (u, p.clone(), 2.0))
                .collect()
        };
        let targets = render_overlay_scene_d2d(&mut surf, &timed, None, false, None, None, None, None, &[])
            .expect("render");
        assert_eq!(targets.len(), 2, "3 overlapping shapes should merge into 1 group + 1 distant circle");
        let cluster = targets.iter().find(|t| t.uids.len() == 3).expect("3-shape cluster").clone();

        // Render again in hovered state -> hollow interior must have alpha >= 1 for effortless grabbing!
        let _ = render_overlay_scene_d2d(
            &mut surf,
            &timed,
            Some(cluster.key_uid),
            false,
            None,
            None,
            None,
            None,
            &[],
        )
        .expect("render hovered");
        let center_alpha = (surf.pixels()[300 * 1280 + 300] >> 24) & 0xFF;
        assert!(center_alpha >= 1, "hovered cluster interior must catch mouse clicks, got alpha={}", center_alpha);

        let mut s = ctrl.scene.lock().unwrap();
        s.hit_targets = targets;
        assert!(s.translate_uids(&cluster.uids, 120.0, 60.0));
        match (&s.primitives[0], &s.primitives[1], &s.primitives[2], &s.primitives[3]) {
            (
                DrawPrimitive::Circle { cx, cy, .. },
                DrawPrimitive::Rect { x1: sx1, y1: sy1, .. },
                DrawPrimitive::Rect { x1: rx1, y1: ry1, .. },
                DrawPrimitive::Circle { cx: fx, cy: fy, .. },
            ) => {
                assert!((*cx - 420.0).abs() < 0.1 && (*cy - 360.0).abs() < 0.1);
                assert!((*sx1 - 380.0).abs() < 0.1 && (*sy1 - 320.0).abs() < 0.1);
                assert!((*rx1 - 360.0).abs() < 0.1 && (*ry1 - 340.0).abs() < 0.1);
                // Distant circle stays completely untouched
                assert!((*fx - 950.0).abs() < 0.1 && (*fy - 500.0).abs() < 0.1);
            }
            _ => panic!("unexpected primitive types"),
        }
        // Closing the group removes all 3 overlapping shapes while keeping the distant circle!
        assert!(s.remove_uids(&cluster.uids));
        assert_eq!(s.primitives.len(), 1);
    }

    #[test]
    fn tiered_ai_annotation_policy_allows_tier1_drags_and_passes_through_tier2() {
        let ctrl = OverlayController::new();
        // Tier 1a: Label card at (160, 140)
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"text1","color":"white","size":22.0,"points":["160,140"],"text":"可拖动的回应卡片"}),
            Some("lbl1"), 1280, 720, 0, 0, 1280, 720,
        );
        // Tier 1b: Compact hollow circle at (420, 320, r=42)
        ctrl.apply_command_to_scene(
            &json!({"type":"circle","cx":420,"cy":320,"r":42,"color":"cyan","width":3.0}),
            Some("c_small"), 1280, 720, 0, 0, 1280, 720,
        );
        // Large hollow framing box (360x300) at (640..1000, 180..480): border=Tier 1, hollow center=Tier 2
        ctrl.apply_command_to_scene(
            &json!({"type":"rect","x1":640,"y1":180,"x2":1000,"y2":480,"color":"yellow","width":3.0}),
            Some("big_frame"), 1280, 720, 0, 0, 1280, 720,
        );
        // Tier 2: Giant screen-wide backdrop frame (>= 65% of 1280x720) -> never AI-draggable
        ctrl.apply_command_to_scene(
            &json!({"type":"rect","x1":20,"y1":20,"x2":1260,"y2":700,"color":"blue","width":2.0}),
            Some("backdrop"), 1280, 720, 0, 0, 1280, 720,
        );

        let mut surf = D2dSurface::new(1280, 720).expect("d2d");
        let timed: Vec<(u64, DrawPrimitive, f32)> = {
            let mut s = ctrl.scene.lock().unwrap();
            s.ensure_parallel_vecs(Instant::now());
            s.primitives
                .iter()
                .zip(s.primitive_uids.iter())
                .map(|(p, &u)| (u, p.clone(), 2.0))
                .collect()
        };
        let targets = render_overlay_scene_d2d(&mut surf, &timed, None, false, None, None, None, None, &[])
            .expect("render");
        {
            let mut s = ctrl.scene.lock().unwrap();
            s.hit_targets = targets.clone();
        }

        // Giant backdrop border is Tier 2 -> Passthrough (never hijacks AI drags)
        assert_eq!(ctrl.classify_ai_target(20, 360), OverlayAiTarget::Passthrough);

        // Large unhovered hollow frame: empty center (820, 330) -> Tier 2 Passthrough!
        assert_eq!(ctrl.classify_ai_target(820, 330), OverlayAiTarget::Passthrough);
        // Large hollow frame border (640, 330) -> Tier 1 DraggableBody!
        assert!(matches!(
            ctrl.classify_ai_target(640, 330),
            OverlayAiTarget::DraggableBody(_)
        ));

        // Compact hollow circle center (420, 320) -> Tier 1 DraggableBody!
        assert!(matches!(
            ctrl.classify_ai_target(420, 320),
            OverlayAiTarget::DraggableBody(_)
        ));

        // Label card: drag moves it cleanly, hover reveals `×`, and dismiss removes it
        let card = targets.iter().find(|t| t.is_label_card).expect("label target").clone();
        let cx = (card.rect.0 + 30.0) as i32;
        let cy = (card.rect.1 + 14.0) as i32;
        assert_eq!(ctrl.classify_ai_target(cx, cy), OverlayAiTarget::DraggableBody(card.key_uid));
        assert!(ctrl.begin_ai_drag(cx, cy));
        assert!(ctrl.update_ai_drag(cx + 90, cy + 45));
        ctrl.end_ai_drag();
        {
            let s = ctrl.scene.lock().unwrap();
            match &s.primitives[0] {
                DrawPrimitive::Label { x, y, .. } => {
                    assert!((*x - 250.0).abs() < 0.5 && (*y - 185.0).abs() < 0.5);
                }
                other => panic!("expected moved label, got {:?}", other),
            }
        }

        // Hover moved card -> `×` badge becomes Tier 1 CloseButton -> dismiss removes label
        let close_x = (card.close_cx + 90.0) as i32;
        let close_y = (card.close_cy + 45.0) as i32;
        ctrl.sync_ai_hover(cx + 90, cy + 45);
        assert_eq!(
            ctrl.classify_ai_target(close_x, close_y),
            OverlayAiTarget::CloseButton(card.key_uid)
        );
        assert!(ctrl.dismiss_ai_target(card.key_uid));
        assert_eq!(ctrl.scene.lock().unwrap().primitives.len(), 3);
    }

    #[test]
    fn selection_lasso_followed_by_open_drag_moves_label_and_pen_arrows_and_typing_dot_work() {
        let ctrl = OverlayController::new();
        // Exact wire sequence observed when user asked AI to move "你好" to the right:
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"text1","color":"white","size":22.0,"points":["560,552"],"text":"你好"}),
            Some("hi_lbl"), 1280, 720, 0, 0, 1280, 720,
        );
        // 1. Closed lasso around "你好"
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"selection","points":["554,538","619,538","619,570","554,570","554,538"]}),
            Some("sel_1"), 1280, 720, 0, 0, 1280, 720,
        );
        assert_eq!(ctrl.scene.lock().unwrap().selected_indices, vec![0]);

        // 2. Open 2-point selection drag starting inside the selected box -> translates by (+150, 0)!
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"selection","points":["585,555","735,555"]}),
            Some("sel_move"), 1280, 720, 0, 0, 1280, 720,
        );
        match &ctrl.scene.lock().unwrap().primitives[0] {
            DrawPrimitive::Label { x, y, .. } => {
                assert!((*x - 710.0).abs() < 0.5, "expected x=710 after +150 move, got {}", x);
                assert!((*y - 552.0).abs() < 0.5, "expected y=552, got {}", y);
            }
            other => panic!("expected moved Label, got {:?}", other),
        }

        // 3. Model-drawn 3-stroke `pen` arrows (shaft + 2 barbs) render faithfully without
        // synthetic duplicate arrowheads, AND lopsided barb angles are symmetrically centered
        // around the shaft's arrival direction (including curved 3-point shafts), while explicit
        // `tool: "arrow"` still enables arrowheads.
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"pen","color":"cyan","size":4.0,"points":["660,595","610,651","587,661"]}),
            Some("arr_shaft"), 1280, 720, 0, 0, 2560, 1440,
        );
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"pen","color":"cyan","size":4.0,"points":["587,661","593,647"]}),
            Some("arr_barb1"), 1280, 720, 0, 0, 2560, 1440,
        );
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"pen","color":"cyan","size":4.0,"points":["587,661","602,658"]}),
            Some("arr_barb2"), 1280, 720, 0, 0, 2560, 1440,
        );
        ctrl.apply_command_to_scene(
            &json!({"type":"computer.ink","tool":"arrow","color":"cyan","size":4.0,"points":["1058,245","1113,207"]}),
            Some("explicit_arrow"), 1280, 720, 0, 0, 2560, 1440,
        );
        {
            let s = ctrl.scene.lock().unwrap();
            match (&s.primitives[1], &s.primitives[2], &s.primitives[3], &s.primitives[4]) {
                (
                    DrawPrimitive::Polyline { points: p_shaft, arrowhead: a_shaft, .. },
                    DrawPrimitive::Polyline { points: p_b1, arrowhead: a_b1, .. },
                    DrawPrimitive::Polyline { points: p_b2, arrowhead: a_b2, .. },
                    DrawPrimitive::Polyline { arrowhead: a_exp, .. },
                ) => {
                    assert!(!*a_shaft, "pen shaft must not get duplicate synthetic arrowhead");
                    assert!(!*a_b1, "pen barb 1 must not get backward synthetic arrowhead");
                    assert!(!*a_b2, "pen barb 2 must not get backward synthetic arrowhead");
                    assert!(*a_exp, "explicit tool=arrow must still render an arrowhead");

                    // Verify the two wings are now centered symmetrically around the shaft arrival dir
                    let tip = *p_shaft.last().unwrap();
                    let prev = p_shaft[p_shaft.len() - 2];
                    let sl = (prev.0 - tip.0).hypot(prev.1 - tip.1);
                    let back = ((prev.0 - tip.0) / sl, (prev.1 - tip.1) / sl);
                    let w1 = (p_b1[1].0 - tip.0, p_b1[1].1 - tip.1);
                    let w2 = (p_b2[1].0 - tip.0, p_b2[1].1 - tip.1);
                    let l1 = w1.0.hypot(w1.1);
                    let l2 = w2.0.hypot(w2.1);
                    assert!((l1 - l2).abs() < 0.5, "arrow wings should have equal length ({} vs {})", l1, l2);
                    let dot1 = (w1.0 * back.0 + w1.1 * back.1) / l1;
                    let dot2 = (w2.0 * back.0 + w2.1 * back.1) / l2;
                    assert!((dot1 - dot2).abs() < 0.01, "shaft must bisect wings symmetrically ({} vs {})", dot1, dot2);
                    let cross1 = back.0 * w1.1 - back.1 * w1.0;
                    let cross2 = back.0 * w2.1 - back.1 * w2.0;
                    assert!(cross1 * cross2 < 0.0, "wings must stay on opposite sides of shaft");
                }
                _ => panic!("expected four polylines"),
            }
        }

        // 4. Typing trailing dot is active during reveal, fades gently after, then disappears
        assert!(label_typing_dot_state("你好世界", 0.05).is_some());
        let dur = label_reveal_duration_s("你好世界") + 0.10;
        let dot = label_typing_dot_state("你好世界", dur);
        assert!(dot.is_some() && dot.unwrap().0 < 0.92);
        assert!(label_typing_dot_state("你好世界", label_reveal_duration_s("你好世界") + 0.40).is_none());
    }

    #[test]
    fn persistent_live_cua_cursor_stays_visible_without_fading_and_clears_on_stop() {
        let ctrl = OverlayController::new();
        assert!(!ctrl.scene.lock().unwrap().has_active_cua_cursor());

        assert!(ctrl.set_cua_cursor_live_state(true, 640, 360));
        {
            let mut s = ctrl.scene.lock().unwrap();
            assert!(s.has_active_cua_cursor());
            assert!(!s.is_empty());
            // Simulate 10 seconds of idle time: persistent cursor stays at alpha=1.0!
            s.cua_cursor.as_mut().unwrap().last_updated = Instant::now() - Duration::from_secs(10);
            assert!(s.has_active_cua_cursor());
            let cur = s.cua_cursor.as_ref().unwrap();
            let params = compute_cua_cursor_draw_params(cur, 0.0, true).expect("persistent draw");
            assert_eq!(params.0, 640.0);
            assert_eq!(params.1, 360.0);
            assert!((params.3 - 1.0).abs() < 1e-5, "persistent cursor must stay alpha=1.0");
            // Non-persistent mode would have expired after 10s
            assert!(compute_cua_cursor_draw_params(cur, 0.0, false).is_none());
        }

        // Stopping live session immediately hides the pointer
        assert!(!ctrl.set_cua_cursor_live_state(false, 0, 0));
        let s = ctrl.scene.lock().unwrap();
        assert!(!s.has_active_cua_cursor());
        assert!(s.cua_cursor.is_none());
        assert!(s.is_empty());
    }
}
