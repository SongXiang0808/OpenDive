//! Redesigned Skydive-aligned Floating Composer Capsule, NoticePill / TaskPill stack,
//! Context Menu, System Tray icon, Global Launcher Hotkey, and Native Popup Coordinator.
//!
//! Aligns with official `Skydive.exe` (`Skydive.xaml`, `ComposerMaterial.xaml`, `NoticePill.xaml`,
//! `TaskPill.xaml`, `TaskWorkingTitle.xaml`, `ClickPausePillWindows`, `TaskNotes.xaml`, `Feedback.xaml`):
//! - Frosted Midnight Obsidian Dark & Porcelain Mist Light themes (`ThemePalette`)
//! - Animated 6-petal Blossom orb emblem + Submission Glow shimmer bar
//! - Inline clickable Reasoning Effort chip (`Low` / `Med` / `High` / `XHi`)
//! - 4-bar animated live microphone waveform (`Bar0..Bar3`)
//! - Official `NoticePill` (Safety Checking, Dark Safety Blocked verdict with red `blocked` tag,
//!   Connection Error + Retry) AND `TaskPill` (shimmer working title + `Esc` keycap hint + Notes quick button)
//! - Official Context Menu + System Tray + Global Launcher Hotkey (`Ctrl+Alt+Space` / `Ctrl+Shift+Space` / `Ctrl+Space`)
//! - Live hooks connecting `ReviewBroker` to `review_modal::spawn_review_modal`

pub mod canvas;
pub mod d2d;
pub mod overlay;
pub mod popups;
pub mod render;
pub mod review_modal;

use crate::core::accounts::SharedAppState;
use crate::core::logx;
use crate::core::safety::build_preview_audit_review;
use crate::core::session::{self, SessionConfig, SessionHandle, UiEvent};
use crate::media::capture;
use crate::platform::win32;
use crate::web;
use d2d::{ColorF, D2dSurface, GradientStop, ParagraphAlign, Point2F, TextAlign};
use render::{
    create_cjk_control_font, create_ui_font, delete_ui_font, dist, play_chime, sd_rounded_box,
    ChimeKind, ThemePalette,
};
use std::process::Command;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

static PILL_HWND_RAW: AtomicIsize = AtomicIsize::new(0);
static EDIT_HWND_RAW: AtomicIsize = AtomicIsize::new(0);
static LAST_EXTERNAL_FG_HWND: AtomicIsize = AtomicIsize::new(0);

pub fn is_own_hwnd(hwnd: win32::HWND) -> bool {
    if hwnd.is_null() {
        return false;
    }
    if overlay::is_overlay_hwnd(hwnd)
        || review_modal::is_review_modal_hwnd(hwnd)
        || popups::is_popup_hwnd(hwnd)
    {
        return true;
    }
    let h = hwnd as isize;
    let pill = PILL_HWND_RAW.load(Ordering::Acquire);
    let edit = EDIT_HWND_RAW.load(Ordering::Acquire);
    if (pill != 0 && h == pill) || (edit != 0 && h == edit) {
        return true;
    }
    let mut pid: win32::DWORD = 0;
    unsafe {
        win32::GetWindowThreadProcessId(hwnd, &mut pid);
        pid != 0 && pid == win32::GetCurrentProcessId()
    }
}

/// Tier 0 hard self-lock check: returns `true` when screen coordinate `(sx, sy)` falls inside
/// OpenDive's protected chrome (floating composer pill, input edit control, or any open high-risk
/// review modal). AI pointer actions may NEVER click or drag anything inside Tier 0 surfaces.
pub fn is_point_in_protected_ui(sx: i32, sy: i32) -> bool {
    if review_modal::any_modal_contains_point(sx, sy) {
        return true;
    }
    for slot in [&PILL_HWND_RAW, &EDIT_HWND_RAW] {
        let raw = slot.load(Ordering::Acquire);
        if raw == 0 {
            continue;
        }
        let hw = raw as win32::HWND;
        let mut r = win32::RECT::default();
        unsafe {
            if win32::IsWindowVisible(hw) != 0
                && win32::GetWindowRect(hw, &mut r) != 0
                && sx >= r.left
                && sx < r.right
                && sy >= r.top
                && sy < r.bottom
            {
                return true;
            }
        }
    }
    false
}

pub fn last_external_foreground_hwnd() -> Option<win32::HWND> {
    let raw = LAST_EXTERNAL_FG_HWND.load(Ordering::Acquire);
    if raw != 0 {
        let hw = raw as win32::HWND;
        if unsafe { win32::IsWindowVisible(hw) } != 0 && !is_own_hwnd(hw) {
            return Some(hw);
        }
    }
    None
}

pub fn restore_external_foreground() {
    unsafe {
        let fg = win32::GetForegroundWindow();
        if !fg.is_null() && !is_own_hwnd(fg) {
            return;
        }
        if let Some(ext) = last_external_foreground_hwnd() {
            let _ = win32::BringWindowToTop(ext);
            let _ = win32::SetForegroundWindow(ext);
        }
    }
}

pub fn set_pill_click_through(passthrough: bool) {
    overlay::overlay().set_click_through(passthrough);
    for slot in [&PILL_HWND_RAW, &EDIT_HWND_RAW] {
        let raw = slot.load(Ordering::Acquire);
        if raw != 0 {
            let hw = raw as win32::HWND;
            unsafe {
                let ex = win32::GetWindowLongPtrW(hw, win32::GWL_EXSTYLE);
                let next = if passthrough {
                    ex | (win32::WS_EX_TRANSPARENT as isize) | (win32::WS_EX_LAYERED as isize)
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
}

// Official Skydive XAML-aligned floating composer geometry (logical DIPs):
// - Composer capsule: 38 DIP tall (`CornerRadius=19`, matching `Skydive.xaml` 36/18 + CJK breathing room)
// - Toolbar buttons: 24×24 DIP (`CornerRadius=12`, `SubtleButtonStyle`, transparent until hovered)
// - Close button: 20×20 DIP (`CornerRadius=10`, top-right hover-only `Margin 0,-6,-6,0`)
// - Bottom TaskPill / NoticePill: exact `PILL_HEIGHT=28`, `PILL_RADIUS=14`, `PILL_FONT=11.5`
const LOGICAL_W: f32 = 424.0;
const LOGICAL_H: f32 = 114.0;

const TOP_X: f32 = 22.0;
const TOP_Y: f32 = 14.0;
const TOP_W: f32 = 380.0;
const TOP_H: f32 = 38.0;
const TOP_R: f32 = 19.0;

const BLOSSOM_CX: f32 = 41.0;
const BLOSSOM_CY: f32 = 33.0;
const BLOSSOM_R: f32 = 11.5;

const EDIT_X: f32 = 60.0;
const EDIT_Y: f32 = 23.0;
const EDIT_W: f32 = 224.0;
const EDIT_H: f32 = 20.0;

const REASON_X: f32 = 288.0;
const REASON_Y: f32 = 21.0;
const REASON_W: f32 = 34.0;
const REASON_H: f32 = 24.0;

const MIC_CX: f32 = 341.0;
const MIC_CY: f32 = 33.0;
const MIC_R: f32 = 12.0;

const ACT_CX: f32 = 374.0;
const ACT_CY: f32 = 33.0;
const ACT_R: f32 = 12.0;

const CLOSE_CX: f32 = 399.0;
const CLOSE_CY: f32 = 15.0;
const CLOSE_R: f32 = 10.0;

const BOT_Y: f32 = 60.0;
const BOT_H: f32 = 28.0;
const BOT_R: f32 = 14.0;

const TIMER_ID: usize = 1;
const SMOKE_TIMER_ID: usize = 2;
const SNAP_TIMER_ID: usize = 3;
const HOTKEY_ID: i32 = 0x5344;
const WM_TRAY_ICON: win32::UINT = win32::WM_APP + 41;

// Context menu command IDs
const CMD_REASON_LOW: usize = 101;
const CMD_REASON_MED: usize = 102;
const CMD_REASON_HIGH: usize = 103;
const CMD_REASON_XHIGH: usize = 104;
const CMD_SAFETY_HIGH: usize = 111;
const CMD_SAFETY_STRICT: usize = 112;
const CMD_SAFETY_SERVER: usize = 113;
const CMD_THEME_DARK: usize = 121;
const CMD_THEME_LIGHT: usize = 122;
const CMD_THEME_AUTO: usize = 123;
const CMD_OPEN_NOTES: usize = 131;
const CMD_OPEN_CANVAS: usize = 132;
const CMD_CLEAR_ANNOTATIONS: usize = 133;
const CMD_TEST_AUDIT: usize = 134;
const CMD_OPEN_FEEDBACK: usize = 135;
const CMD_OPEN_PANEL: usize = 136;
const CMD_OPEN_LOGS: usize = 137;
const CMD_TOGGLE_TASK_MEMORY: usize = 138;
const CMD_RELAUNCH_ADMIN: usize = 139;
const CMD_HANDOFF_EXTRACT: usize = 140;
const CMD_HANDOFF_HYDRATE: usize = 141;
const CMD_TOGGLE_INHERIT_MEMORY: usize = 142;
const CMD_QUIT: usize = 199;
const CMD_SWITCH_ACCOUNT_BASE: usize = 1000;

#[derive(Clone, Debug)]
pub struct UiOptions {
    pub model: Option<String>,
    pub reasoning: Option<String>,
    pub fps: Option<u32>,
    pub force_no_mic: bool,
    pub initial_prompt: String,
    pub window_title: Option<String>,
    pub smoke_ui_ms: Option<u64>,
    pub ui_screenshot: Option<String>,
    pub preview_error: Option<String>,
    pub preview_state: Option<String>,
    pub preview_theme: Option<String>,
    pub open_panel_on_start: bool,
    pub panel_port: Option<u16>,
    pub debug_mode: bool,
    pub debug_dir: Option<String>,
    pub backend_mode: Option<String>,
    pub lora_endpoint: Option<String>,
    pub lora_api_key: Option<String>,
    pub lora_max_steps: Option<u32>,
}

#[derive(Clone, Debug, PartialEq)]
enum NoticeStyle {
    Neutral,
    Connecting,
    LiveTask,
    StallWarning,
    SafetyChecking,
    SafetyBlocked,
    Error,
}

#[derive(Clone, Debug, PartialEq)]
enum UiPhase {
    Idle,
    Connecting(String),
    Live {
        status: String,
        working_title: String,
        action: String,
        ai_message: String,
        rtt_ms: f64,
        safety_checking: bool,
        safety_blocked: Option<String>,
        stall_warning: Option<String>,
        stall_dismissed: bool,
        elevation_warning: Option<String>,
        elevation_dismissed: bool,
    },
    Finished(String),
    Error(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hit {
    None,
    Drag,
    InputArea,
    Blossom,
    Reasoning,
    Mic,
    Action,
    Close,
    NoticeAction,
    NoticeDismiss,
    StatusBar,
}

#[derive(Clone, Copy, Default)]
struct RectF {
    x: f32,
    y: f32,
    w: f32,
    h: f32,
}

impl RectF {
    fn contains(&self, px: f32, py: f32) -> bool {
        px >= self.x && px <= self.x + self.w && py >= self.y && py <= self.y + self.h
    }
}

#[derive(Clone, Copy)]
struct SnapAnim {
    start_x: i32,
    start_y: i32,
    target_x: i32,
    target_y: i32,
    started: std::time::Instant,
    duration_ms: f32,
}

/// Computes the 7 official Skydive-style dock anchor window origins `(win_x, win_y)` inside `work`:
/// `[TopCenter, TopLeft, TopRight, BottomLeft, BottomCenter, BottomRight, ScreenCenter]`.
fn snap_anchors_for_work_area(work: win32::RECT, scale: f32) -> [(i32, i32); 7] {
    let pad_l = (TOP_X * scale).round() as i32;
    let pad_t = (TOP_Y * scale).round() as i32;
    let cap_w = (TOP_W * scale).round() as i32;
    let cap_h = (TOP_H * scale).round() as i32;
    let stack_h = ((BOT_Y + BOT_H - TOP_Y) * scale).round() as i32;
    let margin_x = (18.0 * scale).round() as i32;
    let margin_top = (16.0 * scale).round() as i32;
    let margin_bot = (12.0 * scale).round() as i32;

    let left_x = work.left + margin_x - pad_l;
    let right_x = work.right - margin_x - cap_w - pad_l;
    let center_x = work.left + ((work.right - work.left) - cap_w) / 2 - pad_l;

    let top_y = work.top + margin_top - pad_t;
    let bottom_y = (work.bottom - margin_bot - stack_h - pad_t).max(top_y);
    let mid_y = work.top + ((work.bottom - work.top) - cap_h) / 2 - pad_t;

    [
        (center_x, top_y),
        (left_x, top_y),
        (right_x, top_y),
        (left_x, bottom_y),
        (center_x, bottom_y),
        (right_x, bottom_y),
        (center_x, mid_y),
    ]
}

fn clamp_to_work_area(raw_x: i32, raw_y: i32, work: win32::RECT, scale: f32) -> (i32, i32) {
    let pad_l = (TOP_X * scale).round() as i32;
    let pad_t = (TOP_Y * scale).round() as i32;
    let cap_w = (TOP_W * scale).round() as i32;
    let cap_h = (TOP_H * scale).round() as i32;
    let edge = (8.0 * scale).round() as i32;
    let min_x = work.left + edge - pad_l;
    let max_x = (work.right - edge - cap_w - pad_l).max(min_x);
    let min_y = work.top + edge - pad_t;
    let max_y = (work.bottom - edge - cap_h - pad_t).max(min_y);
    (raw_x.clamp(min_x, max_x), raw_y.clamp(min_y, max_y))
}

/// Live magnetic snap while dragging: locks onto any of the 7 corner/center anchors within 36 DIP,
/// or aligns smoothly to horizontal/vertical screen center within 22 DIP.
fn compute_drag_snap(raw_x: i32, raw_y: i32, work: win32::RECT, scale: f32) -> (i32, i32, bool) {
    let (cx, cy) = clamp_to_work_area(raw_x, raw_y, work, scale);
    let anchors = snap_anchors_for_work_area(work, scale);
    let point_radius = 36.0 * scale;
    let mut best: Option<(f32, (i32, i32))> = None;
    for &(ax, ay) in &anchors {
        let d = ((cx - ax) as f32).hypot((cy - ay) as f32);
        if d <= point_radius && best.is_none_or(|(bd, _)| d < bd) {
            best = Some((d, (ax, ay)));
        }
    }
    if let Some((_, (sx, sy))) = best {
        return (sx, sy, true);
    }

    // Gentle center-axis alignment magnets while moving vertically or horizontally
    let axis_radius = 22.0 * scale;
    let center_x = anchors[0].0;
    let mid_y = anchors[6].1;
    let mut out_x = cx;
    let mut out_y = cy;
    let mut snapped = false;
    if ((cx - center_x).abs() as f32) <= axis_radius {
        out_x = center_x;
        snapped = true;
    }
    if ((cy - mid_y).abs() as f32) <= axis_radius {
        out_y = mid_y;
        snapped = true;
    }
    (out_x, out_y, snapped)
}

/// Release snap target (`snapSpring`): glides cleanly into the nearest corner or center anchor
/// when released within 76 DIP of it, otherwise rests freely inside the monitor work area.
fn compute_release_snap(cur_x: i32, cur_y: i32, work: win32::RECT, scale: f32) -> (i32, i32) {
    let (cx, cy) = clamp_to_work_area(cur_x, cur_y, work, scale);
    let anchors = snap_anchors_for_work_area(work, scale);
    let catch_radius = 76.0 * scale;
    let mut best: Option<(f32, (i32, i32))> = None;
    for &(ax, ay) in &anchors {
        let d = ((cx - ax) as f32).hypot((cy - ay) as f32);
        if d <= catch_radius && best.is_none_or(|(bd, _)| d < bd) {
            best = Some((d, (ax, ay)));
        }
    }
    if let Some((_, target)) = best {
        return target;
    }
    let center_x = anchors[0].0;
    let out_x = if ((cx - center_x).abs() as f32) <= 28.0 * scale {
        center_x
    } else {
        cx
    };
    (out_x, cy)
}

struct AppState {
    hwnd: win32::HWND,
    edit_hwnd: win32::HWND,
    orig_edit_proc: win32::WNDPROC,
    edit_bg_brush: win32::HBRUSH,
    edit_ctrl_font: win32::HFONT,
    edit_font: win32::HFONT,
    text_font: win32::HFONT,
    badge_font: win32::HFONT,
    btn_font: win32::HFONT,
    palette: ThemePalette,
    theme_setting: String,
    hotkey_setting: String,
    tray_added: bool,
    scale: f32,
    win_w: i32,
    win_h: i32,
    win_x: i32,
    win_y: i32,

    opts: UiOptions,
    shared: Arc<SharedAppState>,
    phase: UiPhase,
    last_prompt: String,
    mic_enabled: Arc<AtomicBool>,
    mic_level: Arc<AtomicU32>,
    session: Option<SessionHandle>,
    ui_rx: Option<mpsc::UnboundedReceiver<UiEvent>>,
    rt: tokio::runtime::Runtime,

    hover: Hit,
    dragging: bool,
    snapped_during_drag: bool,
    snap_anim: Option<SnapAnim>,
    drag_start_cursor: win32::POINT,
    drag_start_win: win32::POINT,
    tracking_leave: bool,
    anim_tick: u32,
    edit_focused: bool,

    status_rect: RectF,
    notice_action_rect: RectF,
    notice_dismiss_rect: RectF,
    dirty: bool,
    edit_visible: bool,
    d2d: Option<D2dSurface>,
    started_at: std::time::Instant,
    auto_reconnect_times: std::collections::VecDeque<std::time::Instant>,
}

impl AppState {
    fn is_active(&self) -> bool {
        matches!(self.phase, UiPhase::Connecting(_) | UiPhase::Live { .. })
    }

    fn px(&self, logical: f32) -> i32 {
        (logical * self.scale).round() as i32
    }

    fn current_reasoning(&self) -> String {
        self.opts
            .reasoning
            .clone()
            .unwrap_or_else(|| self.shared.store.lock().unwrap().settings().reasoning)
    }

    fn reasoning_short_label(&self) -> &'static str {
        match self.current_reasoning().as_str() {
            "none" | "minimal" => "Min",
            "xlow" => "XLo",
            "medium" => "Med",
            "high" => "High",
            "xhigh" | "max" => "XHi",
            _ => "Low",
        }
    }

    fn apply_theme(&mut self, theme: &str) {
        let next_pal = ThemePalette::resolve(theme);
        if next_pal != self.palette || self.theme_setting != theme {
            self.palette = next_pal;
            self.theme_setting = theme.to_string();
            unsafe {
                win32::DeleteObject(self.edit_bg_brush);
                self.edit_bg_brush = win32::CreateSolidBrush(next_pal.edit_bg_bgr);
                win32::InvalidateRect(self.edit_hwnd, ptr::null(), 1);
            }
            self.dirty = true;
        }
    }

    fn apply_hotkey(&mut self, hotkey: &str) {
        if self.hotkey_setting == hotkey || self.opts.smoke_ui_ms.is_some() {
            return;
        }
        unsafe {
            let _ = win32::UnregisterHotKey(self.hwnd, HOTKEY_ID);
            let mods = match hotkey {
                "ctrl+space" => Some(win32::MOD_CONTROL | win32::MOD_NOREPEAT),
                "ctrl+shift+space" => Some(win32::MOD_CONTROL | win32::MOD_SHIFT | win32::MOD_NOREPEAT),
                "ctrl+alt+space" => Some(win32::MOD_CONTROL | win32::MOD_ALT | win32::MOD_NOREPEAT),
                _ => None,
            };
            if let Some(m) = mods {
                let ok = win32::RegisterHotKey(self.hwnd, HOTKEY_ID, m, win32::VK_SPACE);
                logx::info("UI", &format!("Global hotkey '{}' registered={}", hotkey, ok != 0));
            }
        }
        self.hotkey_setting = hotkey.to_string();
    }

    fn notice_display(&self) -> Option<(NoticeStyle, String, Option<&'static str>, bool)> {
        match &self.phase {
            UiPhase::Idle => None,
            UiPhase::Connecting(msg) => Some((NoticeStyle::Connecting, msg.clone(), None, false)),
            UiPhase::Live {
                status,
                working_title,
                action,
                ai_message,
                rtt_ms,
                safety_checking,
                safety_blocked,
                stall_warning,
                elevation_warning,
                ..
            } => {
                if *safety_checking {
                    return Some((
                        NoticeStyle::SafetyChecking,
                        "正在进行高危安全审核 (Checking safety)…".to_string(),
                        None,
                        false,
                    ));
                }
                if let Some(ref blocked) = safety_blocked {
                    return Some((
                        NoticeStyle::SafetyBlocked,
                        blocked.clone(),
                        Some("审核"),
                        true,
                    ));
                }
                if let Some(ref elev) = elevation_warning {
                    return Some((
                        NoticeStyle::StallWarning,
                        elev.clone(),
                        Some("提权重启"),
                        true,
                    ));
                }
                if let Some(ref stall) = stall_warning {
                    return Some((
                        NoticeStyle::StallWarning,
                        stall.clone(),
                        Some("重连"),
                        true,
                    ));
                }
                if !ai_message.is_empty() {
                    return Some((NoticeStyle::LiveTask, ai_message.clone(), None, false));
                }
                if !working_title.is_empty() {
                    return Some((NoticeStyle::LiveTask, working_title.clone(), None, false));
                }
                let mut s = if !action.is_empty() {
                    format!("Listening · {}", action)
                } else if *rtt_ms > 0.5 || status == "Live" {
                    "Listening".to_string()
                } else {
                    status.clone()
                };
                if s.is_empty() {
                    s = "Listening".to_string();
                }
                Some((NoticeStyle::LiveTask, s, None, false))
            }
            UiPhase::Finished(msg) => Some((NoticeStyle::Neutral, msg.clone(), Some("反馈"), true)),
            UiPhase::Error(msg) => Some((NoticeStyle::Error, shorten_error(msg), Some("Retry"), false)),
        }
    }

    fn hit_test(&self, lx: f32, ly: f32) -> Hit {
        if self.hover != Hit::None && dist(lx, ly, CLOSE_CX, CLOSE_CY) <= CLOSE_R + 2.5 {
            return Hit::Close;
        }
        if dist(lx, ly, ACT_CX, ACT_CY) <= ACT_R + 1.5 {
            return Hit::Action;
        }
        if dist(lx, ly, MIC_CX, MIC_CY) <= MIC_R + 1.5 {
            return Hit::Mic;
        }
        if lx >= REASON_X && lx <= REASON_X + REASON_W && ly >= REASON_Y && ly <= REASON_Y + REASON_H {
            return Hit::Reasoning;
        }
        if dist(lx, ly, BLOSSOM_CX, BLOSSOM_CY) <= BLOSSOM_R + 2.5 {
            return Hit::Blossom;
        }
        if self.notice_dismiss_rect.w > 0.0 && self.notice_dismiss_rect.contains(lx, ly) {
            return Hit::NoticeDismiss;
        }
        if self.notice_action_rect.w > 0.0 && self.notice_action_rect.contains(lx, ly) {
            return Hit::NoticeAction;
        }
        if self.status_rect.w > 0.0 && self.status_rect.contains(lx, ly) {
            return Hit::StatusBar;
        }
        if lx >= EDIT_X
            && lx <= EDIT_X + EDIT_W
            && ly >= TOP_Y + 4.0
            && ly <= TOP_Y + TOP_H - 4.0
        {
            return Hit::InputArea;
        }
        if sd_rounded_box(
            lx - (TOP_X + TOP_W * 0.5),
            ly - (TOP_Y + TOP_H * 0.5),
            TOP_W * 0.5,
            TOP_H * 0.5,
            TOP_R,
        ) <= 0.0
        {
            return Hit::Drag;
        }
        Hit::None
    }

    fn show_esc_stop_hint(&self) -> bool {
        self.is_active() && !self.edit_focused && self.read_edit_text().is_empty()
    }

    fn sync_edit_visibility(&mut self) {
        let should_show = !self.show_esc_stop_hint() && self.opts.ui_screenshot.is_none();
        if should_show != self.edit_visible {
            self.edit_visible = should_show;
            unsafe {
                win32::ShowWindow(
                    self.edit_hwnd,
                    if should_show {
                        win32::SW_SHOWNOACTIVATE
                    } else {
                        win32::SW_HIDE
                    },
                );
            }
        }
    }

    fn read_edit_text(&self) -> String {
        unsafe {
            let mut buf = [0u16; 1024];
            let n = win32::GetWindowTextW(self.edit_hwnd, buf.as_mut_ptr(), buf.len() as i32);
            if n <= 0 {
                return String::new();
            }
            String::from_utf16_lossy(&buf[..n as usize])
                .trim()
                .to_string()
        }
    }

    fn clear_edit_text(&self) {
        unsafe {
            let empty = win32::wide("");
            win32::SetWindowTextW(self.edit_hwnd, empty.as_ptr());
        }
    }

    fn cycle_reasoning(&mut self) {
        let cur = self.current_reasoning();
        let next = match cur.as_str() {
            "low" => "medium",
            "medium" => "high",
            "high" => "xhigh",
            _ => "low",
        };
        self.set_reasoning(next);
    }

    fn set_reasoning(&mut self, level: &str) {
        self.opts.reasoning = Some(level.to_string());
        if let Ok(mut store) = self.shared.store.lock() {
            let mut s = store.settings();
            s.reasoning = level.to_string();
            let _ = store.update_settings(s);
        }
        self.dirty = true;
        self.render();
    }

    fn set_safety_policy(&mut self, policy: &str) {
        if let Ok(mut store) = self.shared.store.lock() {
            let mut s = store.settings();
            s.safety_policy = policy.to_string();
            let _ = store.update_settings(s);
        }
        self.dirty = true;
        self.render();
    }

    fn set_theme_setting(&mut self, theme: &str) {
        if let Ok(mut store) = self.shared.store.lock() {
            let mut s = store.settings();
            s.theme = theme.to_string();
            let _ = store.update_settings(s);
        }
        self.apply_theme(theme);
        self.render();
    }

    fn toggle_task_memory(&mut self) {
        let mut next_val = true;
        if let Ok(mut store) = self.shared.store.lock() {
            let mut s = store.settings();
            s.task_memory_enabled = !s.task_memory_enabled;
            next_val = s.task_memory_enabled;
            let _ = store.update_settings(s);
        }
        logx::info(
            "UI",
            &format!(
                "Native task memory (Beta) toggled -> {} (applies on next session/reconnect)",
                if next_val { "ON" } else { "OFF" }
            ),
        );
        self.dirty = true;
        self.render();
    }

    fn trigger_preview_audit(&self) {
        let review = build_preview_audit_review();
        let _ = self.shared.reviews.post_async_review(review);
    }

    fn show_context_menu(&mut self, sx: i32, sy: i32) {
        let (settings, accounts) = {
            let store = self.shared.store.lock().unwrap();
            (store.settings(), store.list_public())
        };
        let reasoning = self.current_reasoning();
        unsafe {
            let menu = win32::CreatePopupMenu();
            if menu.is_null() {
                return;
            }
            let add_to = |target: win32::HMENU, id: usize, label: &str, checked: bool| {
                let w = win32::wide(label);
                let flags = win32::MF_STRING | if checked { win32::MF_CHECKED } else { 0 };
                win32::AppendMenuW(target, flags, id, w.as_ptr());
            };
            let add = |id: usize, label: &str, checked: bool| add_to(menu, id, label, checked);
            let sep_in = |target: win32::HMENU| {
                win32::AppendMenuW(target, win32::MF_SEPARATOR, 0, ptr::null());
            };
            let sep = || sep_in(menu);

            // Top-level quick account switcher & cross-account memory handoff submenu
            let acct_sub = win32::CreatePopupMenu();
            if !acct_sub.is_null() {
                let active_label = accounts
                    .iter()
                    .find(|a| a.is_active)
                    .map(|a| a.label.as_str())
                    .unwrap_or("未导入（回退 Codex）");
                if accounts.is_empty() {
                    let empty_w = win32::wide("暂无账号（点击下方打开控制台导入）");
                    win32::AppendMenuW(
                        acct_sub,
                        win32::MF_STRING | win32::MF_GRAYED,
                        0,
                        empty_w.as_ptr(),
                    );
                } else {
                    for (i, a) in accounts.iter().take(60).enumerate() {
                        let status_cn = match a.status.as_str() {
                            "ready" => "就绪",
                            "cooldown" => "限流冷却",
                            "quota_full" => "额度已满",
                            "expired" => "已过期",
                            "expiring" => "即将过期",
                            "disabled" => "已停用",
                            other => other,
                        };
                        let quota_hint = a
                            .quota
                            .as_ref()
                            .and_then(|q| q.primary_used_percent)
                            .map(|p| format!(" · 5h:{:.0}%", p))
                            .unwrap_or_default();
                        let item_label = format!(
                            "{} [{}]{}",
                            a.label, status_cn, quota_hint
                        );
                        add_to(acct_sub, CMD_SWITCH_ACCOUNT_BASE + i, &item_label, a.is_active);
                    }
                }
                sep_in(acct_sub);
                add_to(
                    acct_sub,
                    CMD_TOGGLE_INHERIT_MEMORY,
                    "换号自动继承原账号记忆（推荐）",
                    settings.inherit_memory_on_switch,
                );
                add_to(
                    acct_sub,
                    CMD_HANDOFF_EXTRACT,
                    "① 从当前旧号提取加密笔记 → 交接包",
                    false,
                );
                add_to(
                    acct_sub,
                    CMD_HANDOFF_HYDRATE,
                    "② 将继承记忆写入当前新号原生库",
                    false,
                );
                sep_in(acct_sub);
                add_to(acct_sub, CMD_OPEN_PANEL, "管理账号池与换号记忆…", false);

                let sub_title = format!("切换账号 ({})", active_label);
                let sub_title_w = win32::wide(&sub_title);
                win32::AppendMenuW(
                    menu,
                    win32::MF_STRING | win32::MF_POPUP,
                    acct_sub as usize,
                    sub_title_w.as_ptr(),
                );
                sep();
            }

            add(CMD_REASON_LOW, "推理强度: Low（极速）", reasoning == "low");
            add(CMD_REASON_MED, "推理强度: Medium（均衡）", reasoning == "medium");
            add(CMD_REASON_HIGH, "推理强度: High（深度）", reasoning == "high");
            add(CMD_REASON_XHIGH, "推理强度: XHigh（极限）", reasoning == "xhigh" || reasoning == "max");
            sep();
            add(CMD_SAFETY_HIGH, "安全审核: 高危操作弹窗审核（推荐）", settings.safety_policy == "high_risk");
            add(CMD_SAFETY_STRICT, "安全审核: 严格全量审核", settings.safety_policy == "strict");
            add(CMD_SAFETY_SERVER, "安全审核: 仅服务端 Confirm", settings.safety_policy == "server_only");
            sep();
            add(CMD_THEME_DARK, "外观主题: 暗夜玻璃 (Dark)", settings.theme == "dark");
            add(CMD_THEME_LIGHT, "外观主题: 瓷白通透 (Light)", settings.theme == "light");
            add(CMD_THEME_AUTO, "外观主题: 跟随 Windows 系统", settings.theme == "auto");
            sep();
            add(CMD_OPEN_NOTES, "任务笔记与 VFS 记忆 (Task Notes)…", false);
            add(CMD_TOGGLE_TASK_MEMORY, "原生任务记忆协议 (Task Memory Beta)", settings.task_memory_enabled);
            add(CMD_OPEN_CANVAS, "打开协作画布 (Skydive Canvas)…", false);
            add(CMD_CLEAR_ANNOTATIONS, "清除全部屏幕标注 (Clear Annotations)", false);
            add(CMD_TEST_AUDIT, "预览高危操作审核弹窗…", false);
            add(CMD_OPEN_FEEDBACK, "提交会话反馈 (Feedback)…", false);
            sep();
            add(CMD_OPEN_PANEL, "打开 Web 管理控制台 (Settings)…", false);
            add(CMD_OPEN_LOGS, "查看本地脱敏诊断日志…", false);
            if win32::is_current_process_elevated() {
                add(CMD_RELAUNCH_ADMIN, "管理员权限运行中 (支持管理员窗口)", true);
            } else {
                add(CMD_RELAUNCH_ADMIN, "以管理员身份重启 (支持操控管理员窗口)…", false);
            }
            sep();
            add(CMD_QUIT, "退出 OpenDive", false);

            let _ = win32::SetForegroundWindow(self.hwnd);
            let cmd = win32::TrackPopupMenu(
                menu,
                win32::TPM_LEFTALIGN | win32::TPM_RETURNCMD | win32::TPM_NONOTIFY | win32::TPM_RIGHTBUTTON,
                sx,
                sy,
                0,
                self.hwnd,
                ptr::null(),
            ) as usize;
            let _ = win32::PostMessageW(self.hwnd, win32::WM_NULL, 0, 0);
            win32::DestroyMenu(menu);

            if cmd >= CMD_SWITCH_ACCOUNT_BASE && cmd < CMD_SWITCH_ACCOUNT_BASE + accounts.len().min(60) {
                let idx = cmd - CMD_SWITCH_ACCOUNT_BASE;
                if let Some(target) = accounts.get(idx) {
                    self.on_switch_account(&target.id);
                }
                return;
            }

            match cmd {
                CMD_REASON_LOW => self.set_reasoning("low"),
                CMD_REASON_MED => self.set_reasoning("medium"),
                CMD_REASON_HIGH => self.set_reasoning("high"),
                CMD_REASON_XHIGH => self.set_reasoning("xhigh"),
                CMD_SAFETY_HIGH => self.set_safety_policy("high_risk"),
                CMD_SAFETY_STRICT => self.set_safety_policy("strict"),
                CMD_SAFETY_SERVER => self.set_safety_policy("server_only"),
                CMD_THEME_DARK => self.set_theme_setting("dark"),
                CMD_THEME_LIGHT => self.set_theme_setting("light"),
                CMD_THEME_AUTO => self.set_theme_setting("auto"),
                CMD_OPEN_NOTES => popups::open_task_notes_window(self.shared.clone()),
                CMD_TOGGLE_TASK_MEMORY => self.toggle_task_memory(),
                CMD_TOGGLE_INHERIT_MEMORY => self.toggle_inherit_memory(),
                CMD_HANDOFF_EXTRACT => self.on_trigger_handoff_extract(),
                CMD_HANDOFF_HYDRATE => self.on_trigger_handoff_hydrate(),
                CMD_OPEN_CANVAS => {
                    canvas::canvas_manager().open_or_update(None, Some("Skydive Canvas"), 620, 440, None);
                }
                CMD_CLEAR_ANNOTATIONS => overlay::overlay().clear_annotations(),
                CMD_TEST_AUDIT => self.trigger_preview_audit(),
                CMD_OPEN_FEEDBACK => popups::open_feedback_window(self.shared.clone()),
                CMD_OPEN_PANEL => self.on_open_panel(),
                CMD_OPEN_LOGS => {
                    let _ = Command::new("notepad.exe").arg(logx::log_path()).spawn();
                }
                CMD_RELAUNCH_ADMIN => self.on_relaunch_elevated(),
                CMD_QUIT => {
                    win32::PostMessageW(self.hwnd, win32::WM_CLOSE, 0, 0);
                }
                _ => {}
            }
        }
    }

    fn toggle_inherit_memory(&mut self) {
        if let Ok(mut store) = self.shared.store.lock() {
            let mut s = store.settings();
            s.inherit_memory_on_switch = !s.inherit_memory_on_switch;
            let on = s.inherit_memory_on_switch;
            let _ = store.update_settings(s);
            logx::info(
                "MEM",
                &format!("Cross-account memory inheritance toggled -> {}", on),
            );
        }
    }

    fn on_switch_account(&mut self, account_id: &str) {
        let switched = {
            let mut store = self.shared.store.lock().unwrap();
            let inherit = store.settings().inherit_memory_on_switch;
            store.switch_active(account_id).map(|a| {
                let lbl = store
                    .display_label_for(&a.id)
                    .unwrap_or_else(|| a.display_name());
                (lbl, inherit)
            })
        };
        match switched {
            Ok((label, inherit)) => {
                let was_active = self.is_active();
                logx::info(
                    "ACCT",
                    &format!(
                        "Tray/Menu 1-click switch -> {} (was_active={}, inherit_memory={})",
                        label, was_active, inherit
                    ),
                );
                if was_active {
                    self.auto_reconnect_times.clear();
                    self.start_session(String::new());
                    self.phase = UiPhase::Connecting(format!(
                        "已切换至 {}，正在重连{}…",
                        label,
                        if inherit { "（保留原记忆）" } else { "" }
                    ));
                } else {
                    self.shared.set_live_status("Idle", Some(label.clone()), None);
                    self.phase = UiPhase::Finished(format!(
                        "已切换账号：{}{} ",
                        label,
                        if inherit { "（将自动继承原记忆）" } else { "" }
                    ));
                }
                self.dirty = true;
                self.render();
            }
            Err(e) => {
                logx::warn("ACCT", &format!("Account switch failed: {}", e));
            }
        }
    }

    fn on_reconnect_active_account(&mut self) {
        let (label, inherit) = {
            let store = self.shared.store.lock().unwrap();
            let lbl = store
                .effective_active_id()
                .and_then(|id| store.display_label_for(&id))
                .unwrap_or_else(|| "当前账号".to_string());
            (lbl, store.settings().inherit_memory_on_switch)
        };
        if self.is_active() {
            self.auto_reconnect_times.clear();
            logx::info(
                "ACCT",
                &format!("Reconnecting live session under switched account {}", label),
            );
            self.start_session(String::new());
            self.phase = UiPhase::Connecting(format!(
                "已切换至 {}，正在无感重连{}…",
                label,
                if inherit { "（保留原记忆）" } else { "" }
            ));
        } else {
            self.shared.set_live_status("Idle", Some(label.clone()), None);
            self.phase = UiPhase::Finished(format!(
                "已切换账号：{}{}",
                label,
                if inherit { "（将自动继承原记忆）" } else { "" }
            ));
        }
        self.dirty = true;
        self.render();
    }

    fn dispatch_or_start_prompt(&mut self, prompt: String) {
        if prompt.trim().is_empty() {
            return;
        }
        if self.is_active() {
            if let Some(sess) = &self.session {
                sess.steer(prompt);
                return;
            }
        }
        self.auto_reconnect_times.clear();
        self.start_session(prompt);
    }

    fn on_trigger_handoff_extract(&mut self) {
        let handoff_path = self.shared.vfs.lock().unwrap().handoff_disk_path();
        let prompt = crate::core::task_memory::build_extract_handoff_prompt(&handoff_path);
        logx::info(
            "MEM",
            &format!(
                "Dispatching 1-click encrypted memory extraction -> {}",
                handoff_path.display()
            ),
        );
        self.dispatch_or_start_prompt(prompt);
    }

    fn on_trigger_handoff_hydrate(&mut self) {
        let standing_vfs = {
            let mut vfs = self.shared.vfs.lock().unwrap();
            let _ = vfs.sync_handoff_from_disk_if_newer();
            vfs.build_standing_context(6000)
        };
        let (data_dir, settings_snap, active_key) = {
            let store = self.shared.store.lock().unwrap();
            let ak = store
                .effective_active_id()
                .and_then(|id| store.get_account(&id))
                .map(|a| a.memory_key())
                .unwrap_or_default();
            (store.data_dir().to_path_buf(), store.settings(), ak)
        };
        let inherited_brief = crate::core::task_memory::resolve_inheritance_source(
            &data_dir,
            &active_key,
            false,
            settings_snap.memory_source_account_key.as_deref(),
            settings_snap.official_skydive_db_path.as_deref(),
            settings_snap.official_skydive_account_key.as_deref(),
        )
        .and_then(|(db, lbl)| {
            crate::core::task_memory::build_cross_account_task_brief(&db, &lbl, 30, 3000)
        })
        .map(|(b, _)| b);
        if standing_vfs.is_none() && inherited_brief.is_none() {
            self.phase = UiPhase::Finished("暂无可写入的跨号记忆，请先提取或编辑 handoff_memory.md".to_string());
            self.dirty = true;
            self.render();
            return;
        }
        let prompt = crate::core::task_memory::build_hydrate_native_memory_prompt(
            standing_vfs.as_deref(),
            inherited_brief.as_deref(),
        );
        logx::info("MEM", "Dispatching 1-click native memory hydration to active account");
        self.dispatch_or_start_prompt(prompt);
    }

    fn start_session(&mut self, prompt: String) {
        self.stop_session_internal();
        self.last_prompt = prompt.clone();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let mic_enabled = self.mic_enabled.clone();
        let mic_level = self.mic_level.clone();
        let (steer_tx, steer_rx) = mpsc::unbounded_channel();
        let (ui_tx, ui_rx) = mpsc::unbounded_channel();

        let settings = self.shared.store.lock().unwrap().settings();
        overlay::overlay().configure(
            settings.show_annotations,
            settings.annotations_in_capture,
            settings.show_cua_cursor,
        );
        self.shared.reviews.clear_session_bypasses();

        let backend_mode = self
            .opts
            .backend_mode
            .clone()
            .unwrap_or(settings.backend_mode);
        let connecting_label = match backend_mode.as_str() {
            "webrtc_lora" => "正在连接 WebRTC LoRA…".to_string(),
            "custom_lora" => "正在连接 G4 LoRA…".to_string(),
            _ => "正在连接 Skydive…".to_string(),
        };
        let cfg = SessionConfig {
            prompt,
            model: self.opts.model.clone().unwrap_or(settings.model),
            reasoning: self.opts.reasoning.clone().unwrap_or(settings.reasoning),
            fps: self.opts.fps.unwrap_or(settings.fps).clamp(1, 30),
            width: 1280,
            height: 720,
            window_title: self.opts.window_title.clone(),
            proof_file: None,
            save_frame: None,
            timeout_secs: None,
            enable_mic: !self.opts.force_no_mic && settings.enable_mic,
            proxy_override: settings.proxy_override,
            debug_mode: self.opts.debug_mode || settings.debug_mode,
            debug_dir: self.opts.debug_dir.clone().or(settings.debug_dir),
            backend_mode,
            lora_endpoint: self.opts.lora_endpoint.clone().or(settings.lora_endpoint),
            lora_api_key: self.opts.lora_api_key.clone().or(settings.lora_api_key),
            lora_max_steps: self.opts.lora_max_steps.unwrap_or(settings.lora_max_steps),
            lora_step_delay_ms: settings.lora_step_delay_ms,
            audio_file: None,
            interactive: true,
            task_memory_enabled: settings.task_memory_enabled,
            share_official_skydive_db: settings.share_official_skydive_db,
            official_skydive_db_path: settings.official_skydive_db_path,
            official_skydive_account_key: settings.official_skydive_account_key,
            inherit_memory_on_switch: settings.inherit_memory_on_switch,
            memory_source_account_key: settings.memory_source_account_key,
        };

        self.session = Some(SessionHandle {
            stop_flag: stop_flag.clone(),
            steer_tx,
        });
        self.ui_rx = Some(ui_rx);
        self.phase = UiPhase::Connecting(connecting_label);
        self.dirty = true;

        let shared = self.shared.clone();
        self.rt.spawn(async move {
            let _ = session::run_session(
                cfg,
                shared,
                stop_flag,
                mic_enabled,
                mic_level,
                steer_rx,
                ui_tx,
            )
            .await;
        });
        self.render();
    }

    fn on_open_panel(&self) {
        let url = self.shared.panel_url().or_else(|| {
            let port = self
                .opts
                .panel_port
                .unwrap_or_else(|| self.shared.store.lock().map(|s| s.settings().panel_port).unwrap_or(17891));
            logx::warn(
                "UI",
                &format!("panel_url not cached yet; falling back to http://127.0.0.1:{}", port),
            );
            Some(format!("http://127.0.0.1:{}", port))
        });
        if let Some(url) = url {
            logx::info("UI", &format!("Opening management panel: {}", url));
            web::open_in_browser(&url);
        }
    }

    fn stop_session_internal(&mut self) {
        if let Some(sess) = self.session.take() {
            sess.stop();
            let sound = self.shared.store.lock().map(|s| s.settings().sound_effects).unwrap_or(false);
            play_chime(ChimeKind::Stop, sound);
        }
        self.shared.reviews.cancel_all("session_stopped");
        overlay::overlay().set_confirm_ring(None);
        overlay::overlay().set_cua_cursor_live(false, 0, 0);
        self.ui_rx = None;
        self.mic_level.store(0.0f32.to_bits(), Ordering::Relaxed);
    }

    fn on_submit(&mut self) {
        let text = self.read_edit_text();
        if self.is_active() {
            if !text.is_empty() {
                if let Some(sess) = &self.session {
                    sess.steer(text);
                    self.clear_edit_text();
                }
            }
            restore_external_foreground();
        } else {
            let prompt = if text.is_empty() {
                String::new()
            } else {
                self.clear_edit_text();
                text
            };
            restore_external_foreground();
            self.auto_reconnect_times.clear();
            self.start_session(prompt);
        }
    }

    fn on_action_button(&mut self) {
        self.auto_reconnect_times.clear();
        if self.is_active() {
            self.stop_session_internal();
            self.phase = UiPhase::Finished("已停止会话".to_string());
            self.dirty = true;
            self.render();
        } else {
            let text = self.read_edit_text();
            if !text.is_empty() {
                self.clear_edit_text();
            }
            self.start_session(text);
        }
    }

    fn on_retry(&mut self) {
        self.auto_reconnect_times.clear();
        let prompt = self.last_prompt.clone();
        self.start_session(prompt);
    }

    fn on_reconnect_live(&mut self) {
        self.auto_reconnect_times.clear();
        logx::info("UI", "User requested 1-click live reconnect from stall banner");
        self.start_session(String::new());
    }

    fn on_relaunch_elevated(&mut self) {
        if win32::is_current_process_elevated() {
            logx::info("UI", "OpenDive is already running with Administrator privileges");
            return;
        }
        logx::info(
            "UI",
            "Requesting Windows UAC elevation to relaunch OpenDive as Administrator",
        );
        self.stop_session_internal();
        match win32::relaunch_as_administrator() {
            Ok(()) => {
                logx::info(
                    "UI",
                    "Elevated OpenDive instance launched; exiting non-elevated instance",
                );
                unsafe {
                    win32::PostMessageW(self.hwnd, win32::WM_CLOSE, 0, 0);
                }
            }
            Err(e) => {
                logx::warn("UI", &format!("UAC elevation not completed: {}", e));
                self.phase = UiPhase::Idle;
                self.dirty = true;
                self.render();
            }
        }
    }

    fn on_auto_reconnect(&mut self, reason: String) {
        let now = std::time::Instant::now();
        while self
            .auto_reconnect_times
            .front()
            .is_some_and(|t| now.duration_since(*t) > std::time::Duration::from_secs(180))
        {
            self.auto_reconnect_times.pop_front();
        }
        if self.auto_reconnect_times.len() >= 3 {
            logx::warn(
                "UI",
                &format!(
                    "Auto-reconnect budget exhausted (3 in 180s); stopping auto-retry ({})",
                    reason
                ),
            );
            self.session = None;
            self.ui_rx = None;
            self.phase =
                UiPhase::Error("连接反复中断，请检查网络或代理节点后点击 Retry".to_string());
            self.dirty = true;
            return;
        }
        self.auto_reconnect_times.push_back(now);
        let attempt = self.auto_reconnect_times.len();
        logx::info(
            "UI",
            &format!("Seamless auto-reconnect #{}/3: {}", attempt, reason),
        );
        self.start_session(String::new());
        self.phase = UiPhase::Connecting(reason);
        self.dirty = true;
        self.render();
    }

    fn on_toggle_mic(&mut self) {
        let next = !self.mic_enabled.load(Ordering::Relaxed);
        self.mic_enabled.store(next, Ordering::Relaxed);
        if !next {
            self.mic_level.store(0.0f32.to_bits(), Ordering::Relaxed);
        }
        logx::info("UI", &format!("Microphone {}", if next { "ON" } else { "MUTED" }));
        self.dirty = true;
        self.render();
    }

    fn poll_events(&mut self) {
        // Sync runtime settings changes from Web Control Panel (theme, hotkey, overlay)
        if self.anim_tick % 10 == 0 {
            let maybe_s = self.shared.store.lock().ok().map(|store| store.settings());
            if let Some(s) = maybe_s {
                if self.opts.preview_theme.is_none() {
                    self.apply_theme(&s.theme);
                }
                self.apply_hotkey(&s.launcher_hotkey);
                overlay::overlay().configure(
                    s.show_annotations,
                    s.annotations_in_capture,
                    s.show_cua_cursor,
                );
            }
        }

        // Handle UI actions dispatched from Web Control Panel
        for act in self.shared.drain_ui_actions() {
            match act.as_str() {
                "open_notes" => popups::open_task_notes_window(self.shared.clone()),
                "open_canvas" => {
                    canvas::canvas_manager().open_or_update(None, Some("Skydive Canvas"), 620, 440, None);
                }
                "open_feedback" => popups::open_feedback_window(self.shared.clone()),
                "clear_annotations" => overlay::overlay().clear_annotations(),
                "test_audit" => self.trigger_preview_audit(),
                "stop_session" => {
                    if self.is_active() {
                        self.on_action_button();
                    }
                }
                "relaunch_elevated" => self.on_relaunch_elevated(),
                "reconnect_active_account" => self.on_reconnect_active_account(),
                "steer_or_start_prompt" => {
                    for p in self.shared.drain_prompt_inject() {
                        self.dispatch_or_start_prompt(p);
                    }
                }
                _ => {}
            }
        }

        let mut drained = Vec::new();
        if let Some(rx) = &mut self.ui_rx {
            while let Ok(ev) = rx.try_recv() {
                drained.push(ev);
            }
        }
        let mut pending_auto_reconnect: Option<String> = None;
        for ev in drained {
            match ev {
                UiEvent::Connecting(msg) => {
                    self.phase = UiPhase::Connecting(msg);
                    self.dirty = true;
                }
                UiEvent::Live { status, .. } => {
                    let was_live = matches!(self.phase, UiPhase::Live { .. });
                    self.phase = UiPhase::Live {
                        status,
                        working_title: String::new(),
                        action: String::new(),
                        ai_message: String::new(),
                        rtt_ms: 0.0,
                        safety_checking: false,
                        safety_blocked: None,
                        stall_warning: None,
                        stall_dismissed: false,
                        elevation_warning: None,
                        elevation_dismissed: false,
                    };
                    if !was_live {
                        let sound = self
                            .shared
                            .store
                            .lock()
                            .map(|s| s.settings().sound_effects)
                            .unwrap_or(true);
                        play_chime(ChimeKind::Start, sound);
                    }
                    self.dirty = true;
                }
                UiEvent::TaskLabel(lbl) => {
                    if let UiPhase::Live { working_title, .. } = &mut self.phase {
                        *working_title = lbl;
                        self.dirty = true;
                    }
                }
                UiEvent::SafetyChecking(active) => {
                    if let UiPhase::Live {
                        safety_checking,
                        safety_blocked,
                        ..
                    } = &mut self.phase
                    {
                        *safety_checking = active;
                        if active {
                            *safety_blocked = None;
                        }
                        self.dirty = true;
                    }
                }
                UiEvent::SafetyBlocked(reason) => {
                    if let UiPhase::Live {
                        safety_checking,
                        safety_blocked,
                        ..
                    } = &mut self.phase
                    {
                        *safety_checking = false;
                        *safety_blocked = Some(reason);
                        self.dirty = true;
                    }
                }
                UiEvent::ActionUpdate(act) => {
                    if let UiPhase::Live {
                        action,
                        ai_message,
                        safety_checking,
                        ..
                    } = &mut self.phase
                    {
                        *safety_checking = false;
                        if !act.starts_with("move(") {
                            ai_message.clear();
                        }
                        *action = act;
                        self.dirty = true;
                    }
                }
                UiEvent::AiMessage(msg) => {
                    if let UiPhase::Live { ai_message, .. } = &mut self.phase {
                        *ai_message = msg;
                        self.dirty = true;
                    }
                }
                UiEvent::StallWarning(opt) => {
                    if let UiPhase::Live {
                        stall_warning,
                        stall_dismissed,
                        ..
                    } = &mut self.phase
                    {
                        match opt {
                            Some(msg) => {
                                if !*stall_dismissed {
                                    *stall_warning = Some(msg);
                                    self.dirty = true;
                                }
                            }
                            None => {
                                *stall_warning = None;
                                *stall_dismissed = false;
                                self.dirty = true;
                            }
                        }
                    }
                }
                UiEvent::ElevationNeeded(opt) => {
                    if let UiPhase::Live {
                        elevation_warning,
                        elevation_dismissed,
                        ..
                    } = &mut self.phase
                    {
                        match opt {
                            Some(msg) => {
                                if !*elevation_dismissed {
                                    *elevation_warning = Some(msg);
                                    self.dirty = true;
                                }
                            }
                            None => {
                                if elevation_warning.is_some() || *elevation_dismissed {
                                    *elevation_warning = None;
                                    *elevation_dismissed = false;
                                    self.dirty = true;
                                }
                            }
                        }
                    }
                }
                UiEvent::AutoReconnect(reason) => {
                    pending_auto_reconnect = Some(reason);
                }
                UiEvent::TerminalNotice { message, received } => {
                    if let UiPhase::Live {
                        safety_checking,
                        safety_blocked,
                        action,
                        ..
                    } = &mut self.phase
                    {
                        *safety_checking = false;
                        *safety_blocked = Some(message);
                        *action = "安全策略已拦截".to_string();
                        self.dirty = true;
                        self.render();
                        received.store(true, Ordering::Release);
                    }
                }
                UiEvent::Stats { rtt_ms: rtt, .. } => {
                    if let UiPhase::Live { rtt_ms, .. } = &mut self.phase {
                        if rtt > 0.5 || *rtt_ms <= 0.5 {
                            *rtt_ms = rtt;
                            self.dirty = true;
                        }
                    }
                }
                UiEvent::Finished(msg) => {
                    let was_live = matches!(self.phase, UiPhase::Live { .. });
                    self.session = None;
                    self.ui_rx = None;
                    self.phase = UiPhase::Finished(msg);
                    if was_live {
                        let sound = self
                            .shared
                            .store
                            .lock()
                            .map(|s| s.settings().sound_effects)
                            .unwrap_or(true);
                        play_chime(ChimeKind::Stop, sound);
                    }
                    self.dirty = true;
                }
                UiEvent::Error(msg) => {
                    self.session = None;
                    self.ui_rx = None;
                    self.phase = UiPhase::Error(msg);
                    self.dirty = true;
                }
            }
        }
        if let Some(reason) = pending_auto_reconnect {
            self.on_auto_reconnect(reason);
        }
    }

    fn sync_edit_position(&self) {
        let flags = if self.edit_visible {
            win32::SWP_NOACTIVATE | win32::SWP_SHOWWINDOW
        } else {
            win32::SWP_NOACTIVATE | win32::SWP_HIDEWINDOW
        };
        unsafe {
            win32::SetWindowPos(
                self.edit_hwnd,
                win32::HWND_TOPMOST,
                self.win_x + self.px(EDIT_X),
                self.win_y + self.px(EDIT_Y),
                self.px(EDIT_W),
                self.px(EDIT_H),
                flags,
            );
        }
    }

    fn render(&mut self) {
        self.sync_edit_visibility();
        let s = self.scale;
        let pal = self.palette;
        let mic_on = self.mic_enabled.load(Ordering::Relaxed);
        let mic_lvl = f32::from_bits(self.mic_level.load(Ordering::Relaxed)).clamp(0.0, 1.0);
        let active = self.is_active();
        let hovered_any = self.hover != Hit::None;
        let show_esc_hint = self.show_esc_stop_hint();
        let show_idle_hint_in_d2d = !self.edit_visible && !show_esc_hint;
        let edit_text_snapshot = if show_idle_hint_in_d2d {
            self.read_edit_text()
        } else {
            String::new()
        };
        let reason_lbl = self.reasoning_short_label();
        let elapsed_s = self.started_at.elapsed().as_secs_f32();
        let notice_opt = self.notice_display();

        let Some(ref mut d2d) = self.d2d else {
            return;
        };
        if d2d.resize(self.win_w, self.win_h).is_err() || d2d.begin_draw().is_err() {
            return;
        }

        let mut status_rect = RectF::default();
        let mut action_rect = RectF::default();
        let mut dismiss_rect = RectF::default();

        // ------------------------------------------------------------------
        // 1. Bottom Dynamic Pill (`TaskPill.xaml` / `NoticePill.xaml` — exact 28 DIP)
        // ------------------------------------------------------------------
        let live_rtt_opt = match self.phase {
            UiPhase::Live { rtt_ms, .. } => Some(rtt_ms),
            _ => None,
        };
        if let Some((ref style, ref text, act_label, can_dismiss)) = notice_opt {
            let font_sz = 11.5 * s;
            let is_blocked = *style == NoticeStyle::SafetyBlocked;
            let left_pad = 10.0;
            let icon_w = 18.0;
            let blocked_tag_w = if is_blocked {
                let bm = d2d.measure_text("blocked", font_sz, 600, 80.0 * s, BOT_H * s, false);
                bm.width / s + 6.0
            } else {
                0.0
            };
            let rtt_text_opt = live_rtt_opt.map(format_live_rtt_badge);
            let rtt_w = if let Some(ref rt) = rtt_text_opt {
                let rm = d2d.measure_text(rt, 10.5 * s, 600, 72.0 * s, 18.0 * s, false);
                (rm.width / s + 16.0).clamp(40.0, 66.0)
            } else {
                0.0
            };
            let act_w = if let Some(lbl) = act_label {
                let m = d2d.measure_text(lbl, 11.0 * s, 600, 90.0 * s, 20.0 * s, false);
                (m.width / s + 20.0).clamp(42.0, 72.0)
            } else {
                0.0
            };
            let dis_w = if can_dismiss { 22.0 } else { 0.0 };
            let rtt_gap = if rtt_w > 0.0 && act_label.is_some() {
                5.0
            } else {
                0.0
            };
            let right_pad = if act_label.is_some() || can_dismiss || rtt_w > 0.0 {
                7.0
            } else {
                12.0
            };
            let gap_after_text = if act_label.is_some() || can_dismiss || rtt_w > 0.0 {
                8.0
            } else {
                0.0
            };

            let max_pill_w = TOP_W;
            let reserved = left_pad
                + icon_w
                + blocked_tag_w
                + gap_after_text
                + rtt_w
                + rtt_gap
                + act_w
                + dis_w
                + right_pad
                + 4.0;
            let max_text_w = (max_pill_w - reserved).max(60.0);
            let tm = d2d.measure_text(text, font_sz, 500, max_text_w * s, BOT_H * s, false);
            let text_w = (tm.width / s + 2.0).min(max_text_w).max(48.0);
            let pill_w = (reserved + text_w).clamp(112.0, max_pill_w);
            let pill_x = TOP_X + (TOP_W - pill_w) * 0.5;

            status_rect = RectF {
                x: pill_x,
                y: BOT_Y,
                w: pill_w,
                h: BOT_H,
            };

            let (bg_top, bg_bot, bg_alpha, border_col, fg_rgb) = match style {
                NoticeStyle::SafetyBlocked => (
                    (55, 57, 59),   // NoticePill.xaml SafetyFill #37393B
                    (50, 52, 54),
                    0.96,
                    ColorF::rgba(255, 255, 255, 0.12),
                    (235, 235, 235), // SafetyTitle #EBEBEB
                ),
                NoticeStyle::StallWarning => {
                    if pal.dark {
                        (
                            (54, 46, 36),
                            (46, 40, 31),
                            0.95,
                            ColorF::rgba(251, 191, 36, 0.30),
                            (254, 240, 202),
                        )
                    } else {
                        (
                            (255, 251, 238),
                            (254, 246, 220),
                            0.97,
                            ColorF::rgba(217, 119, 6, 0.25),
                            (120, 53, 15),
                        )
                    }
                }
                NoticeStyle::Error => {
                    if pal.dark {
                        (
                            (56, 42, 44),
                            (48, 36, 38),
                            0.95,
                            ColorF::rgba(255, 132, 135, 0.28),
                            (250, 230, 230),
                        )
                    } else {
                        (
                            (255, 247, 247),
                            (254, 239, 239),
                            0.97,
                            ColorF::rgba(220, 38, 38, 0.22),
                            (127, 29, 29),
                        )
                    }
                }
                _ => (
                    pal.pill_bg_top,
                    pal.pill_bg_bot,
                    pal.pill_alpha,
                    if pal.dark {
                        ColorF::rgba(255, 255, 255, 0.10)
                    } else {
                        ColorF::rgba(0, 0, 0, 0.09)
                    },
                    pal.text_primary,
                ),
            };

            d2d.draw_soft_shadow_rounded_rect(
                pill_x * s,
                BOT_Y * s,
                pill_w * s,
                BOT_H * s,
                BOT_R * s,
                3.0 * s,
                8.0 * s,
                pal.shadow_rgb,
                pal.shadow_alpha * 0.72,
            );
            d2d.fill_rounded_rect_linear_gradient(
                pill_x * s,
                BOT_Y * s,
                pill_w * s,
                BOT_H * s,
                BOT_R * s,
                Point2F { x: 0.0, y: BOT_Y * s },
                Point2F { x: 0.0, y: (BOT_Y + BOT_H) * s },
                &[
                    GradientStop {
                        position: 0.0,
                        color: ColorF::rgba(bg_top.0, bg_top.1, bg_top.2, bg_alpha),
                    },
                    GradientStop {
                        position: 1.0,
                        color: ColorF::rgba(bg_bot.0, bg_bot.1, bg_bot.2, bg_alpha),
                    },
                ],
            );
            if self.hover == Hit::StatusBar && *style == NoticeStyle::LiveTask {
                d2d.fill_rounded_rect(
                    pill_x * s,
                    BOT_Y * s,
                    pill_w * s,
                    BOT_H * s,
                    BOT_R * s,
                    if pal.dark {
                        ColorF::rgba(255, 255, 255, 0.04)
                    } else {
                        ColorF::rgba(0, 0, 0, 0.03)
                    },
                );
            }
            d2d.draw_rounded_rect(
                (pill_x + 0.5) * s,
                (BOT_Y + 0.5) * s,
                (pill_w - 1.0) * s,
                (BOT_H - 1.0) * s,
                (BOT_R - 0.5) * s,
                border_col,
                1.0 * s,
            );

            // Left icon (12 DIP subtle TaskActivity spinner or clean glyph)
            let icx = (pill_x + left_pad + 6.0) * s;
            let icy = (BOT_Y + BOT_H * 0.5) * s;
            match style {
                NoticeStyle::Connecting | NoticeStyle::LiveTask => {
                    let track = if pal.dark {
                        ColorF::rgba(255, 255, 255, 0.16)
                    } else {
                        ColorF::rgba(0, 0, 0, 0.12)
                    };
                    let arc_col = if pal.dark {
                        ColorF::rgba(255, 255, 255, 0.72)
                    } else {
                        ColorF::rgba(27, 27, 27, 0.68)
                    };
                    let spin_speed = if *style == NoticeStyle::Connecting { 5.8 } else { 3.2 };
                    d2d.draw_circle(icx, icy, 4.8 * s, track, 1.25 * s);
                    d2d.draw_arc(
                        icx,
                        icy,
                        4.8 * s,
                        elapsed_s * spin_speed,
                        std::f32::consts::PI * 1.15,
                        arc_col,
                        1.25 * s,
                    );
                }
                NoticeStyle::SafetyChecking => {
                    let arc_col = ColorF::rgba(pal.accent.0, pal.accent.1, pal.accent.2, 0.90);
                    d2d.draw_circle(icx, icy, 4.8 * s, ColorF::rgba(pal.accent.0, pal.accent.1, pal.accent.2, 0.22), 1.25 * s);
                    d2d.draw_arc(icx, icy, 4.8 * s, elapsed_s * 5.2, std::f32::consts::PI * 1.2, arc_col, 1.3 * s);
                }
                NoticeStyle::SafetyBlocked => {
                    d2d.draw_circle(icx, icy, 5.0 * s, ColorF::rgba(255, 132, 135, 0.92), 1.35 * s);
                    d2d.draw_line(icx, icy - 2.2 * s, icx, icy + 0.6 * s, ColorF::rgba(255, 132, 135, 0.96), 1.35 * s);
                    d2d.fill_circle(icx, icy + 2.4 * s, 0.85 * s, ColorF::rgba(255, 132, 135, 0.96));
                }
                NoticeStyle::StallWarning => {
                    d2d.draw_circle(icx, icy, 5.0 * s, ColorF::rgba(251, 191, 36, 0.92), 1.35 * s);
                    d2d.draw_line(icx, icy - 2.2 * s, icx, icy + 0.6 * s, ColorF::rgba(251, 191, 36, 0.95), 1.35 * s);
                    d2d.fill_circle(icx, icy + 2.4 * s, 0.85 * s, ColorF::rgba(251, 191, 36, 0.95));
                }
                NoticeStyle::Error => {
                    d2d.draw_circle(icx, icy, 5.0 * s, ColorF::rgba(255, 132, 135, 0.92), 1.35 * s);
                    d2d.draw_line(icx - 2.0 * s, icy - 2.0 * s, icx + 2.0 * s, icy + 2.0 * s, ColorF::rgba(255, 132, 135, 0.95), 1.3 * s);
                    d2d.draw_line(icx + 2.0 * s, icy - 2.0 * s, icx - 2.0 * s, icy + 2.0 * s, ColorF::rgba(255, 132, 135, 0.95), 1.3 * s);
                }
                NoticeStyle::Neutral => {
                    d2d.fill_circle(icx, icy, 3.0 * s, ColorF::rgba(pal.text_muted.0, pal.text_muted.1, pal.text_muted.2, 0.85));
                }
            }

            let mut tx = pill_x + left_pad + icon_w;
            if is_blocked {
                d2d.draw_text(
                    "blocked",
                    tx * s,
                    BOT_Y * s,
                    blocked_tag_w * s,
                    BOT_H * s,
                    font_sz,
                    600,
                    ColorF::rgba(255, 132, 135, 1.0), // NoticePill SafetyBlocked #FF8487
                    TextAlign::Leading,
                    ParagraphAlign::Center,
                    false,
                    false,
                );
                tx += blocked_tag_w;
            }

            if *style == NoticeStyle::LiveTask {
                // Authentic 3.6s horizontal sweeping shimmer from `TaskWorkingTitle.xaml`
                d2d.draw_shimmer_text(
                    text,
                    tx * s,
                    BOT_Y * s,
                    (text_w + 2.0) * s,
                    BOT_H * s,
                    font_sz,
                    500,
                    fg_rgb,
                    elapsed_s,
                );
            } else {
                d2d.draw_text(
                    text,
                    tx * s,
                    BOT_Y * s,
                    (text_w + 2.0) * s,
                    BOT_H * s,
                    font_sz,
                    500,
                    ColorF::rgba(fg_rgb.0, fg_rgb.1, fg_rgb.2, 0.94),
                    TextAlign::Leading,
                    ParagraphAlign::Center,
                    false,
                    true,
                );
            }

            // Right-aligned compact official controls (`NoticePill.xaml`: Height=20, CornerRadius=10)
            let mut cur_right = pill_x + pill_w - right_pad;
            if can_dismiss {
                let dsz = 18.0;
                cur_right -= dsz;
                dismiss_rect = RectF {
                    x: cur_right,
                    y: BOT_Y + (BOT_H - dsz) * 0.5,
                    w: dsz,
                    h: dsz,
                };
                let dcx = (dismiss_rect.x + dsz * 0.5) * s;
                let dcy = (dismiss_rect.y + dsz * 0.5) * s;
                if self.hover == Hit::NoticeDismiss {
                    d2d.fill_circle(
                        dcx,
                        dcy,
                        8.5 * s,
                        if pal.dark {
                            ColorF::rgba(255, 255, 255, 0.10)
                        } else {
                            ColorF::rgba(0, 0, 0, 0.08)
                        },
                    );
                }
                let xr = 2.8 * s;
                let xcol = ColorF::rgba(pal.text_secondary.0, pal.text_secondary.1, pal.text_secondary.2, 0.85);
                d2d.draw_line(dcx - xr, dcy - xr, dcx + xr, dcy + xr, xcol, 1.25 * s);
                d2d.draw_line(dcx + xr, dcy - xr, dcx - xr, dcy + xr, xcol, 1.25 * s);
                cur_right -= 4.0;
            }
            if let Some(albl) = act_label {
                let bh = 20.0;
                let bw = act_w;
                cur_right -= bw;
                let by = BOT_Y + (BOT_H - bh) * 0.5;
                action_rect = RectF {
                    x: cur_right,
                    y: by,
                    w: bw,
                    h: bh,
                };
                let bg = if self.hover == Hit::NoticeAction {
                    pal.accent_hover
                } else {
                    pal.accent
                };
                d2d.fill_rounded_rect(
                    cur_right * s,
                    by * s,
                    bw * s,
                    bh * s,
                    10.0 * s,
                    ColorF::rgba(bg.0, bg.1, bg.2, 1.0),
                );
                d2d.draw_text(
                    albl,
                    cur_right * s,
                    by * s,
                    bw * s,
                    bh * s,
                    11.0 * s,
                    600,
                    ColorF::rgba(pal.accent_text.0, pal.accent_text.1, pal.accent_text.2, 1.0),
                    TextAlign::Center,
                    ParagraphAlign::Center,
                    false,
                    false,
                );
                cur_right -= rtt_gap;
            }
            if let (Some(rtt_val), Some(ref rtt_lbl)) = (live_rtt_opt, rtt_text_opt) {
                let bh = 18.0;
                let bw = rtt_w;
                cur_right -= bw;
                let by = BOT_Y + (BOT_H - bh) * 0.5;
                let dot_rgb = live_rtt_dot_color(rtt_val);
                let chip_bg = if pal.dark {
                    ColorF::rgba(255, 255, 255, 0.08)
                } else {
                    ColorF::rgba(0, 0, 0, 0.06)
                };
                let chip_txt = if rtt_val > 0.5 {
                    ColorF::rgba(pal.text_primary.0, pal.text_primary.1, pal.text_primary.2, 0.88)
                } else {
                    ColorF::rgba(
                        pal.text_secondary.0,
                        pal.text_secondary.1,
                        pal.text_secondary.2,
                        0.72,
                    )
                };
                d2d.fill_rounded_rect(cur_right * s, by * s, bw * s, bh * s, 9.0 * s, chip_bg);
                d2d.fill_circle(
                    (cur_right + 7.0) * s,
                    (by + bh * 0.5) * s,
                    2.4 * s,
                    ColorF::rgba(dot_rgb.0, dot_rgb.1, dot_rgb.2, 0.95),
                );
                d2d.draw_text(
                    rtt_lbl,
                    (cur_right + 11.5) * s,
                    by * s,
                    (bw - 14.5) * s,
                    bh * s,
                    10.5 * s,
                    600,
                    chip_txt,
                    TextAlign::Center,
                    ParagraphAlign::Center,
                    false,
                    false,
                );
            }
        }
        self.status_rect = status_rect;
        self.notice_action_rect = action_rect;
        self.notice_dismiss_rect = dismiss_rect;

        // ------------------------------------------------------------------
        // 2. Top Composer Capsule (`Skydive.xaml` + `ComposerMaterial.xaml`)
        // ------------------------------------------------------------------
        d2d.draw_soft_shadow_rounded_rect(
            TOP_X * s,
            TOP_Y * s,
            TOP_W * s,
            TOP_H * s,
            TOP_R * s,
            4.0 * s,
            10.5 * s,
            pal.shadow_rgb,
            pal.shadow_alpha,
        );
        d2d.fill_rounded_rect_linear_gradient(
            TOP_X * s,
            TOP_Y * s,
            TOP_W * s,
            TOP_H * s,
            TOP_R * s,
            Point2F { x: 0.0, y: TOP_Y * s },
            Point2F { x: 0.0, y: (TOP_Y + TOP_H) * s },
            &[
                GradientStop {
                    position: 0.0,
                    color: ColorF::rgba(pal.pill_bg_top.0, pal.pill_bg_top.1, pal.pill_bg_top.2, pal.pill_alpha),
                },
                GradientStop {
                    position: 1.0,
                    color: ColorF::rgba(pal.pill_bg_bot.0, pal.pill_bg_bot.1, pal.pill_bg_bot.2, pal.pill_alpha),
                },
            ],
        );
        // Subtle Fluent hover film (`ComposerHover`: #06FFFFFF / #06000000)
        if hovered_any {
            d2d.fill_rounded_rect(
                (TOP_X + 1.0) * s,
                (TOP_Y + 1.0) * s,
                (TOP_W - 2.0) * s,
                (TOP_H - 2.0) * s,
                (TOP_R - 1.0) * s,
                if pal.dark {
                    ColorF::rgba(255, 255, 255, 0.028)
                } else {
                    ColorF::rgba(0, 0, 0, 0.024)
                },
            );
        }
        // Subtle neutral 1px hairline border (`FlyoutBorderThemeBrush`) — softly highlights sky-blue while snapped to an anchor!
        let hairline = if self.dragging && self.snapped_during_drag {
            ColorF::rgba(146, 199, 249, 0.72)
        } else if pal.dark {
            ColorF::rgba(255, 255, 255, 0.11)
        } else {
            ColorF::rgba(0, 0, 0, 0.09)
        };
        let border_w = if self.dragging && self.snapped_during_drag {
            1.4 * s
        } else {
            1.0 * s
        };
        d2d.draw_rounded_rect(
            (TOP_X + 0.5) * s,
            (TOP_Y + 0.5) * s,
            (TOP_W - 1.0) * s,
            (TOP_H - 1.0) * s,
            (TOP_R - 0.5) * s,
            hairline,
            border_w,
        );
        // Subtle top inner specular highlight (1px thin Fluent glass edge)
        d2d.fill_rounded_rect_linear_gradient(
            (TOP_X + TOP_R) * s,
            (TOP_Y + 1.0) * s,
            (TOP_W - TOP_R * 2.0) * s,
            1.0 * s,
            0.5 * s,
            Point2F { x: (TOP_X + TOP_R) * s, y: 0.0 },
            Point2F { x: (TOP_X + TOP_W - TOP_R) * s, y: 0.0 },
            &[
                GradientStop { position: 0.0, color: ColorF::rgba(255, 255, 255, 0.0) },
                GradientStop {
                    position: 0.5,
                    color: ColorF::rgba(255, 255, 255, if pal.dark { 0.12 } else { 0.72 }),
                },
                GradientStop { position: 1.0, color: ColorF::rgba(255, 255, 255, 0.0) },
            ],
        );

        // `FocusHalo` (`Skydive.xaml`: visible ONLY while typing/focused)
        if self.edit_focused {
            d2d.draw_rounded_rect(
                (TOP_X + 0.75) * s,
                (TOP_Y + 0.75) * s,
                (TOP_W - 1.5) * s,
                (TOP_H - 1.5) * s,
                (TOP_R - 0.75) * s,
                ColorF::rgba(pal.accent.0, pal.accent.1, pal.accent.2, 0.72),
                1.5 * s,
            );
        }

        // Official `SubmissionGlow` (`Skydive.xaml`: Width=120, Height=2, Margin 0,0,0,1, #00FFFFFF -> #94FFFFFF -> #00FFFFFF)
        if active {
            let pulse = 0.68 + 0.32 * (elapsed_s * 3.0).sin();
            let glow_w = 120.0 * s;
            let glow_x = (TOP_X + TOP_W * 0.5) * s - glow_w * 0.5;
            let glow_y = (TOP_Y + TOP_H - 2.2) * s;
            let glow_rgb = if pal.dark { (255, 255, 255) } else { pal.accent };
            let glow_a = (if pal.dark { 0.58 } else { 0.38 }) * pulse;
            d2d.fill_rounded_rect_linear_gradient(
                glow_x,
                glow_y,
                glow_w,
                1.8 * s,
                0.9 * s,
                Point2F { x: glow_x, y: glow_y },
                Point2F { x: glow_x + glow_w, y: glow_y },
                &[
                    GradientStop { position: 0.0, color: ColorF::rgba(glow_rgb.0, glow_rgb.1, glow_rgb.2, 0.0) },
                    GradientStop { position: 0.5, color: ColorF::rgba(glow_rgb.0, glow_rgb.1, glow_rgb.2, glow_a) },
                    GradientStop { position: 1.0, color: ColorF::rgba(glow_rgb.0, glow_rgb.1, glow_rgb.2, 0.0) },
                ],
            );
        }

        // 2.1 Official 6-petal Skydive Blossom + Cursor emblem
        let blossom_angle = if active {
            elapsed_s * 0.85
        } else {
            elapsed_s * 0.14
        };
        let blossom_energy = if active {
            (0.76 + mic_lvl * 0.24).min(1.0)
        } else if self.hover == Hit::Blossom {
            0.48
        } else {
            0.12
        };
        d2d.draw_official_blossom(
            BLOSSOM_CX * s,
            BLOSSOM_CY * s,
            22.0 * s,
            blossom_angle,
            blossom_energy,
            pal.dark,
        );

        // 2.2 Center hint (`[Esc] to stop` when Live & unfocused, or `"Control computer"` in preview)
        if show_esc_hint {
            // Exact `Skydive.xaml` `StopHint`: CornerRadius=3 keycap (10px SemiBold) + "to stop" (13px SemiBold)
            let cap_x = EDIT_X * s;
            let cap_w = 24.0 * s;
            let cap_h = 16.0 * s;
            let cap_y = (TOP_Y + (TOP_H - 16.0) * 0.5) * s;
            let cap_bg = if pal.dark {
                ColorF::rgba(255, 255, 255, 0.14)
            } else {
                ColorF::rgba(0, 0, 0, 0.10)
            };
            d2d.fill_rounded_rect(cap_x, cap_y, cap_w, cap_h, 3.5 * s, cap_bg);
            d2d.draw_text(
                "Esc",
                cap_x,
                cap_y - 0.5 * s,
                cap_w,
                cap_h,
                10.0 * s,
                600,
                ColorF::rgba(pal.text_primary.0, pal.text_primary.1, pal.text_primary.2, 0.92),
                TextAlign::Center,
                ParagraphAlign::Center,
                false,
                false,
            );
            d2d.draw_text(
                "to stop",
                (EDIT_X + 29.0) * s,
                TOP_Y * s,
                (EDIT_W - 30.0) * s,
                TOP_H * s,
                12.5 * s,
                600,
                ColorF::rgba(pal.text_secondary.0, pal.text_secondary.1, pal.text_secondary.2, 0.86),
                TextAlign::Leading,
                ParagraphAlign::Center,
                false,
                true,
            );
        } else if show_idle_hint_in_d2d {
            let (lbl, col) = if edit_text_snapshot.is_empty() {
                ("Control computer", pal.text_secondary)
            } else {
                (edit_text_snapshot.as_str(), pal.text_primary)
            };
            d2d.draw_text(
                lbl,
                EDIT_X * s,
                TOP_Y * s,
                EDIT_W * s,
                TOP_H * s,
                13.0 * s,
                500,
                ColorF::rgba(col.0, col.1, col.2, if edit_text_snapshot.is_empty() { 0.72 } else { 0.96 }),
                TextAlign::Leading,
                ParagraphAlign::Center,
                false,
                true,
            );
        }

        // 2.3 Right Toolbar (`Skydive.xaml` `SubtleButtonStyle` — transparent at rest, subtle hover pill)
        let hover_fill = if pal.dark {
            ColorF::rgba(255, 255, 255, 0.08)
        } else {
            ColorF::rgba(0, 0, 0, 0.06)
        };

        // 2.3a Subtle Reasoning effort text button (`Low` / `Med` / `High` / `XHi`)
        if self.hover == Hit::Reasoning {
            d2d.fill_rounded_rect(
                REASON_X * s,
                REASON_Y * s,
                REASON_W * s,
                REASON_H * s,
                12.0 * s,
                hover_fill,
            );
        }
        let r_col = if self.hover == Hit::Reasoning {
            pal.text_primary
        } else {
            pal.text_secondary
        };
        d2d.draw_text(
            reason_lbl,
            REASON_X * s,
            REASON_Y * s,
            REASON_W * s,
            REASON_H * s,
            11.5 * s,
            500,
            ColorF::rgba(r_col.0, r_col.1, r_col.2, if self.hover == Hit::Reasoning { 0.96 } else { 0.78 }),
            TextAlign::Center,
            ParagraphAlign::Center,
            false,
            false,
        );

        // 2.3b Subtle Mic button (24×24, transparent at rest; 4-bar waveform when active & unmuted)
        let mcx = MIC_CX * s;
        let mcy = MIC_CY * s;
        if self.hover == Hit::Mic {
            d2d.fill_circle(mcx, mcy, MIC_R * s, hover_fill);
        }
        let mic_fg = if mic_on {
            if self.hover == Hit::Mic || active {
                ColorF::rgba(pal.text_primary.0, pal.text_primary.1, pal.text_primary.2, 0.95)
            } else {
                ColorF::rgba(pal.text_secondary.0, pal.text_secondary.1, pal.text_secondary.2, 0.88)
            }
        } else {
            ColorF::rgba(pal.text_muted.0, pal.text_muted.1, pal.text_muted.2, 0.70)
        };
        if mic_on && active {
            // Official `Skydive.xaml` 4-bar Waveform (`Width=1.5`, `Spacing=2.5`, `CornerRadius=0.75`)
            let offsets = [-4.5f32, -1.5, 1.5, 4.5];
            let phases = [0.0f32, 1.5, 2.7, 0.9];
            let idle_base = [4.2f32, 7.2, 5.6, 3.8];
            let t = elapsed_s * 9.0;
            for i in 0..4 {
                let bar_h = if mic_lvl > 0.03 {
                    let wave = 0.35 + 0.65 * (t + phases[i]).sin().abs();
                    (3.4 + 11.0 * mic_lvl.min(1.0) * wave).clamp(3.4, 14.0) * s
                } else {
                    let breath = 0.85 + 0.22 * (elapsed_s * 2.8 + phases[i]).sin();
                    (idle_base[i] * breath).clamp(3.0, 9.0) * s
                };
                let bw = 1.5 * s;
                d2d.fill_rounded_rect(
                    mcx + offsets[i] * s - bw * 0.5,
                    mcy - bar_h * 0.5,
                    bw,
                    bar_h,
                    0.75 * s,
                    mic_fg,
                );
            }
        } else {
            // Crisp minimal 16×16 Direct2D mic vector glyph
            d2d.draw_rounded_rect(
                mcx - 2.3 * s,
                mcy - 6.0 * s,
                4.6 * s,
                7.6 * s,
                2.3 * s,
                mic_fg,
                1.35 * s,
            );
            d2d.draw_arc(
                mcx,
                mcy - 1.2 * s,
                4.8 * s,
                0.15,
                std::f32::consts::PI - 0.30,
                mic_fg,
                1.35 * s,
            );
            d2d.draw_line(mcx, mcy + 3.6 * s, mcx, mcy + 6.2 * s, mic_fg, 1.35 * s);
            d2d.draw_line(mcx - 2.4 * s, mcy + 6.2 * s, mcx + 2.4 * s, mcy + 6.2 * s, mic_fg, 1.35 * s);
            if !mic_on {
                d2d.draw_line(
                    mcx - 5.6 * s,
                    mcy - 5.6 * s,
                    mcx + 5.6 * s,
                    mcy + 5.6 * s,
                    ColorF::rgba(255, 108, 114, 0.90),
                    1.4 * s,
                );
            }
        }

        // 2.3c Primary Start / Stop button (`24×24`, exact `ComposerAction` / `ComposerStopTemplate`)
        let acx = ACT_CX * s;
        let acy = ACT_CY * s;
        if active {
            let stop_bg = if self.hover == Hit::Action {
                pal.stop_bg_hover
            } else {
                pal.stop_bg
            };
            d2d.fill_circle(acx, acy, ACT_R * s, ColorF::rgba(stop_bg.0, stop_bg.1, stop_bg.2, 1.0));
            // Exact `ComposerStopGlyphStyle`: 9×9 DIP, CornerRadius=1.75
            let sq = 8.8 * s;
            d2d.fill_rounded_rect(
                acx - sq * 0.5,
                acy - sq * 0.5,
                sq,
                sq,
                1.75 * s,
                ColorF::rgba(pal.stop_glyph.0, pal.stop_glyph.1, pal.stop_glyph.2, 1.0),
            );
        } else {
            let act_bg = if self.hover == Hit::Action {
                pal.accent_hover
            } else {
                pal.accent
            };
            d2d.fill_circle(acx, acy, ACT_R * s, ColorF::rgba(act_bg.0, act_bg.1, act_bg.2, 1.0));
            // Sleek upward send/launch arrow (matching ChatGPT/Skydive composer action)
            let fg = ColorF::rgba(pal.accent_text.0, pal.accent_text.1, pal.accent_text.2, 1.0);
            d2d.draw_line(acx, acy + 4.0 * s, acx, acy - 4.0 * s, fg, 1.65 * s);
            d2d.draw_line(acx - 3.6 * s, acy - 0.6 * s, acx, acy - 4.2 * s, fg, 1.65 * s);
            d2d.draw_line(acx + 3.6 * s, acy - 0.6 * s, acx, acy - 4.2 * s, fg, 1.65 * s);
        }

        // 2.4 Official Hover-Only Close (`×`) button (`CloseButton`: 20×20, CornerRadius=10, hidden at rest!)
        if hovered_any {
            let ccx = CLOSE_CX * s;
            let ccy = CLOSE_CY * s;
            let (cbg, ca) = if pal.dark {
                ((44, 44, 44), 0.90) // CloseFaceFill #D92C2C2C
            } else {
                ((252, 252, 252), 0.94) // #EAFCFCFC
            };
            d2d.draw_soft_shadow_rounded_rect(
                (CLOSE_CX - CLOSE_R) * s,
                (CLOSE_CY - CLOSE_R) * s,
                (CLOSE_R * 2.0) * s,
                (CLOSE_R * 2.0) * s,
                CLOSE_R * s,
                1.5 * s,
                4.5 * s,
                pal.shadow_rgb,
                pal.shadow_alpha * 0.7,
            );
            d2d.fill_circle(ccx, ccy, CLOSE_R * s, ColorF::rgba(cbg.0, cbg.1, cbg.2, ca));
            if self.hover == Hit::Close {
                d2d.fill_circle(ccx, ccy, CLOSE_R * s, hover_fill);
            }
            d2d.draw_circle(ccx, ccy, (CLOSE_R - 0.5) * s, hairline, 1.0 * s);
            let xr = 3.3 * s;
            let xalpha = if self.hover == Hit::Close { 1.0 } else { 0.85 };
            let xcol = if pal.dark {
                ColorF::rgba(255, 255, 255, xalpha)
            } else {
                ColorF::rgba(27, 27, 27, xalpha)
            };
            d2d.draw_line(ccx - xr, ccy - xr, ccx + xr, ccy + xr, xcol, 1.45 * s);
            d2d.draw_line(ccx + xr, ccy - xr, ccx - xr, ccy + xr, xcol, 1.45 * s);
        }

        if d2d.end_draw().is_ok() {
            d2d.present_to_layered(self.hwnd, self.win_x, self.win_y);
        }
        self.dirty = false;
    }

    fn save_ui_screenshot(&self, path: &str) {
        let Some(ref d2d) = self.d2d else {
            return;
        };
        let w = d2d.width() as usize;
        let h = d2d.height() as usize;
        let bg = if self.palette.dark {
            (22, 24, 28)
        } else {
            (236, 239, 244)
        };
        match capture::save_bgra_composited_png(path, d2d.pixels(), w, h, bg) {
            Ok(_) => logx::info("UI", &format!("Saved UI screenshot -> {}", path)),
            Err(e) => logx::warn("UI", &format!("Failed saving UI screenshot: {}", e)),
        }
    }

    fn install_tray_icon(&mut self) {
        if self.opts.smoke_ui_ms.is_some() || self.tray_added {
            return;
        }
        unsafe {
            let mut nid = win32::NOTIFYICONDATAW::default();
            nid.hWnd = self.hwnd;
            nid.uID = 1;
            nid.uFlags = win32::NIF_MESSAGE | win32::NIF_ICON | win32::NIF_TIP;
            nid.uCallbackMessage = WM_TRAY_ICON;
            nid.hIcon = win32::load_app_icon(true);
            let tip = win32::wide("OpenDive · Skydive AI 桌面助手（右键菜单）");
            let n = tip.len().min(nid.szTip.len() - 1);
            nid.szTip[..n].copy_from_slice(&tip[..n]);
            if win32::Shell_NotifyIconW(win32::NIM_ADD, &nid) != 0 {
                self.tray_added = true;
            }
        }
    }

    fn remove_tray_icon(&mut self) {
        if !self.tray_added {
            return;
        }
        unsafe {
            let mut nid = win32::NOTIFYICONDATAW::default();
            nid.hWnd = self.hwnd;
            nid.uID = 1;
            let _ = win32::Shell_NotifyIconW(win32::NIM_DELETE, &nid);
        }
        self.tray_added = false;
    }
}

pub fn run_floating_ui(opts: UiOptions, shared: Arc<SharedAppState>) -> i32 {
    win32::enable_dpi_awareness();
    unsafe {
        let hinst = win32::GetModuleHandleW(ptr::null());
        let hdc = win32::GetDC(ptr::null_mut());
        let dpi = win32::GetDeviceCaps(hdc, win32::LOGPIXELSX).max(96);
        win32::ReleaseDC(ptr::null_mut(), hdc);
        let scale = (dpi as f32 / 96.0).clamp(1.0, 2.0);

        let win_w = (LOGICAL_W * scale).round() as i32;
        let win_h = (LOGICAL_H * scale).round() as i32;
        let scr_w = win32::GetSystemMetrics(win32::SM_CXSCREEN).max(800);
        let win_x = ((scr_w - win_w) / 2).max(20);
        let win_y = (32.0 * scale).round() as i32;

        let init_settings = shared.store.lock().unwrap().settings();
        let theme_setting = opts
            .preview_theme
            .clone()
            .unwrap_or_else(|| init_settings.theme.clone());
        let palette = ThemePalette::resolve(&theme_setting);

        let class_name = win32::wide("OpenDiveFloatingPill");
        let wc = win32::WNDCLASSEXW {
            cbSize: std::mem::size_of::<win32::WNDCLASSEXW>() as u32,
            style: win32::CS_DBLCLKS,
            lpfnWndProc: Some(main_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: win32::load_app_icon(false),
            hCursor: win32::LoadCursorW(ptr::null_mut(), win32::IDC_ARROW),
            hbrBackground: ptr::null_mut(),
            lpszMenuName: ptr::null(),
            lpszClassName: class_name.as_ptr(),
            hIconSm: win32::load_app_icon(true),
        };
        win32::RegisterClassExW(&wc);

        let title = win32::wide("OpenDive");
        let hwnd = win32::CreateWindowExW(
            win32::WS_EX_TOPMOST
                | win32::WS_EX_LAYERED
                | win32::WS_EX_TOOLWINDOW
                | win32::WS_EX_NOACTIVATE,
            class_name.as_ptr(),
            title.as_ptr(),
            win32::WS_POPUP | win32::WS_VISIBLE,
            win_x,
            win_y,
            win_w,
            win_h,
            ptr::null_mut(),
            ptr::null_mut(),
            hinst,
            ptr::null_mut(),
        );
        if hwnd.is_null() {
            logx::error("UI", "Failed creating floating pill window");
            return 1;
        }
        win32::SetWindowDisplayAffinity(hwnd, win32::WDA_EXCLUDEFROMCAPTURE);

        let edit_class = win32::wide("EDIT");
        let edit_hwnd = win32::CreateWindowExW(
            win32::WS_EX_TOPMOST | win32::WS_EX_TOOLWINDOW | win32::WS_EX_LAYERED,
            edit_class.as_ptr(),
            ptr::null(),
            win32::WS_POPUP | win32::WS_VISIBLE | win32::ES_LEFT | win32::ES_AUTOHSCROLL,
            win_x + (EDIT_X * scale).round() as i32,
            win_y + (EDIT_Y * scale).round() as i32,
            (EDIT_W * scale).round() as i32,
            (EDIT_H * scale).round() as i32,
            hwnd,
            ptr::null_mut(),
            hinst,
            ptr::null_mut(),
        );
        win32::SetLayeredWindowAttributes(edit_hwnd, 0, 255, win32::LWA_ALPHA);
        win32::SetWindowDisplayAffinity(edit_hwnd, win32::WDA_EXCLUDEFROMCAPTURE);
        PILL_HWND_RAW.store(hwnd as isize, Ordering::Release);
        EDIT_HWND_RAW.store(edit_hwnd as isize, Ordering::Release);

        let edit_ctrl_font = create_cjk_control_font(13.0 * scale, win32::FW_NORMAL);
        let edit_font = create_ui_font("Segoe UI", 13.0 * scale, win32::FW_NORMAL);
        let text_font = create_ui_font("Segoe UI", 11.5 * scale, win32::FW_MEDIUM);
        let badge_font = create_ui_font("Segoe UI", 10.5 * scale, win32::FW_SEMIBOLD);
        let btn_font = create_ui_font("Segoe UI", 11.0 * scale, win32::FW_SEMIBOLD);

        win32::SendMessageW(edit_hwnd, win32::WM_SETFONT, edit_ctrl_font as usize, 1);
        let cue = win32::wide("Control computer");
        win32::SendMessageW(edit_hwnd, win32::EM_SETCUEBANNER, 1, cue.as_ptr() as isize);
        if !opts.initial_prompt.is_empty() {
            let init_w = win32::wide(&opts.initial_prompt);
            win32::SetWindowTextW(edit_hwnd, init_w.as_ptr());
        }

        let orig_proc_raw = win32::SetWindowLongPtrW(
            edit_hwnd,
            win32::GWLP_WNDPROC,
            edit_subclass_proc as *const () as isize,
        );
        let orig_edit_proc: win32::WNDPROC = if orig_proc_raw != 0 {
            Some(std::mem::transmute::<
                isize,
                unsafe extern "system" fn(
                    win32::HWND,
                    win32::UINT,
                    win32::WPARAM,
                    win32::LPARAM,
                ) -> win32::LRESULT,
            >(orig_proc_raw))
        } else {
            None
        };

        let rt = match tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        {
            Ok(r) => r,
            Err(e) => {
                logx::error("UI", &format!("Failed starting Tokio runtime: {}", e));
                return 1;
            }
        };

        let panel_port = opts.panel_port.unwrap_or(init_settings.panel_port);
        let init_mic = !opts.force_no_mic && init_settings.enable_mic;

        // Wire live native High-Risk Audit Modal hooks into ReviewBroker!
        if opts.smoke_ui_ms.is_none() {
            let shared_hook = shared.clone();
            shared.reviews.install_ui_hooks(
                Arc::new(move |rev| {
                    let (theme, sound) = shared_hook
                        .store
                        .lock()
                        .map(|s| {
                            let st = s.settings();
                            (st.theme, st.sound_effects)
                        })
                        .unwrap_or_else(|_| ("dark".to_string(), true));
                    review_modal::spawn_review_modal(
                        rev,
                        shared_hook.reviews.clone(),
                        theme,
                        sound,
                    );
                }),
                Arc::new(|rev_id| {
                    review_modal::dismiss_review_modal(rev_id);
                }),
            );

            match rt.block_on(web::start_panel_server(shared.clone(), panel_port)) {
                Ok(url) => {
                    if opts.open_panel_on_start {
                        web::open_in_browser(&url);
                    }
                }
                Err(e) => {
                    logx::warn("WEB", &format!("Failed starting panel server: {}", e));
                }
            }
        }

        let phase = if let Some(ref err_msg) = opts.preview_error {
            UiPhase::Error(err_msg.clone())
        } else {
            match opts.preview_state.as_deref() {
                Some("live") => UiPhase::Live {
                    status: "Live · Skydive".to_string(),
                    working_title: "正在分析屏幕并准备执行任务".to_string(),
                    action: "click(640,360)".to_string(),
                    ai_message: String::new(),
                    rtt_ms: 42.0,
                    safety_checking: false,
                    safety_blocked: None,
                    stall_warning: None,
                    stall_dismissed: false,
                    elevation_warning: None,
                    elevation_dismissed: false,
                },
                Some("safety") => UiPhase::Live {
                    status: "Live · Skydive".to_string(),
                    working_title: String::new(),
                    action: String::new(),
                    ai_message: String::new(),
                    rtt_ms: 48.0,
                    safety_checking: false,
                    safety_blocked: Some("高危删除操作需要人工审核，当前未执行".to_string()),
                    stall_warning: None,
                    stall_dismissed: false,
                    elevation_warning: None,
                    elevation_dismissed: false,
                },
                Some("checking") => UiPhase::Live {
                    status: "Live".to_string(),
                    working_title: String::new(),
                    action: String::new(),
                    ai_message: String::new(),
                    rtt_ms: 48.0,
                    safety_checking: true,
                    safety_blocked: None,
                    stall_warning: None,
                    stall_dismissed: false,
                    elevation_warning: None,
                    elevation_dismissed: false,
                },
                _ => UiPhase::Idle,
            }
        };

        let mut state = Box::new(AppState {
            hwnd,
            edit_hwnd,
            orig_edit_proc,
            edit_bg_brush: win32::CreateSolidBrush(palette.edit_bg_bgr),
            edit_ctrl_font,
            edit_font,
            text_font,
            badge_font,
            btn_font,
            palette,
            theme_setting,
            hotkey_setting: String::new(),
            tray_added: false,
            scale,
            win_w,
            win_h,
            win_x,
            win_y,
            mic_enabled: Arc::new(AtomicBool::new(init_mic)),
            mic_level: Arc::new(AtomicU32::new(0.0f32.to_bits())),
            last_prompt: opts.initial_prompt.clone(),
            opts,
            shared,
            phase,
            session: None,
            ui_rx: None,
            rt,
            hover: Hit::None,
            dragging: false,
            snapped_during_drag: false,
            snap_anim: None,
            drag_start_cursor: win32::POINT::default(),
            drag_start_win: win32::POINT::default(),
            tracking_leave: false,
            anim_tick: 0,
            edit_focused: false,
            status_rect: RectF::default(),
            notice_action_rect: RectF::default(),
            notice_dismiss_rect: RectF::default(),
            dirty: true,
            edit_visible: true,
            d2d: D2dSurface::new(win_w, win_h).ok(),
            started_at: std::time::Instant::now(),
            auto_reconnect_times: std::collections::VecDeque::new(),
        });

        state.install_tray_icon();
        state.apply_hotkey(&init_settings.launcher_hotkey);
        state.render();
        state.sync_edit_position();
        if let Some(ref shot_path) = state.opts.ui_screenshot.clone() {
            state.save_ui_screenshot(shot_path);
        }

        let state_ptr = Box::into_raw(state);
        win32::SetWindowLongPtrW(hwnd, win32::GWLP_USERDATA, state_ptr as isize);
        win32::SetWindowLongPtrW(edit_hwnd, win32::GWLP_USERDATA, state_ptr as isize);

        win32::SetTimer(hwnd, TIMER_ID, 33, ptr::null());
        if let Some(ms) = (*state_ptr).opts.smoke_ui_ms {
            win32::SetTimer(hwnd, SMOKE_TIMER_ID, ms.max(100) as u32, ptr::null());
        }

        win32::ShowWindow(hwnd, win32::SW_SHOWNOACTIVATE);
        if (*state_ptr).edit_visible {
            win32::ShowWindow(edit_hwnd, win32::SW_SHOWNOACTIVATE);
        }
        logx::info(
            "UI",
            &format!(
                "Floating capsule ready ({}x{} px @ {:.0}% DPI, pos={},{}). Right-click or click sliders for Skydive tools & popups.",
                win_w,
                win_h,
                scale * 100.0,
                win_x,
                win_y
            ),
        );

        let mut msg = win32::MSG::default();
        while win32::GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
            win32::TranslateMessage(&msg);
            win32::DispatchMessageW(&msg);
        }

        let ptr_after = win32::GetWindowLongPtrW(hwnd, win32::GWLP_USERDATA) as *mut AppState;
        if !ptr_after.is_null() {
            let mut st = Box::from_raw(ptr_after);
            st.remove_tray_icon();
            let _ = win32::UnregisterHotKey(hwnd, HOTKEY_ID);
            st.stop_session_internal();
            win32::DeleteObject(st.edit_bg_brush);
            delete_ui_font(st.edit_ctrl_font);
            delete_ui_font(st.edit_font);
            delete_ui_font(st.text_font);
            delete_ui_font(st.badge_font);
            delete_ui_font(st.btn_font);
            win32::SetWindowLongPtrW(hwnd, win32::GWLP_USERDATA, 0);
        }
        0
    }
}

unsafe extern "system" fn edit_subclass_proc(
    hwnd: win32::HWND,
    msg: win32::UINT,
    wparam: win32::WPARAM,
    lparam: win32::LPARAM,
) -> win32::LRESULT {
    let ptr = win32::GetWindowLongPtrW(hwnd, win32::GWLP_USERDATA) as *mut AppState;
    if ptr.is_null() {
        return win32::DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let st = &mut *ptr;
    match msg {
        win32::WM_SETFOCUS => {
            st.edit_focused = true;
            st.dirty = true;
        }
        0x0008 => {
            // WM_KILLFOCUS
            st.edit_focused = false;
            st.dirty = true;
        }
        win32::WM_KEYDOWN => {
            if wparam == win32::VK_RETURN {
                st.on_submit();
                return 0;
            }
            if wparam == win32::VK_ESCAPE {
                if !st.read_edit_text().is_empty() {
                    st.clear_edit_text();
                } else if st.is_active() {
                    st.on_action_button();
                }
                return 0;
            }
        }
        win32::WM_CHAR if wparam == win32::VK_RETURN => {
            return 0;
        }
        win32::WM_RBUTTONUP => {
            let mut pt = win32::POINT::default();
            win32::GetCursorPos(&mut pt);
            st.show_context_menu(pt.x, pt.y);
            return 0;
        }
        _ => {}
    }
    win32::CallWindowProcW(st.orig_edit_proc, hwnd, msg, wparam, lparam)
}

unsafe extern "system" fn main_wnd_proc(
    hwnd: win32::HWND,
    msg: win32::UINT,
    wparam: win32::WPARAM,
    lparam: win32::LPARAM,
) -> win32::LRESULT {
    let ptr = win32::GetWindowLongPtrW(hwnd, win32::GWLP_USERDATA) as *mut AppState;
    if ptr.is_null() {
        return win32::DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let st = &mut *ptr;

    match msg {
        win32::WM_HOTKEY if wparam as i32 == HOTKEY_ID => {
            win32::ShowWindow(hwnd, win32::SW_SHOW);
            win32::ShowWindow(st.edit_hwnd, win32::SW_SHOW);
            let _ = win32::SetForegroundWindow(st.edit_hwnd);
            win32::SetFocus(st.edit_hwnd);
            return 0;
        }
        WM_TRAY_ICON => {
            let ev = (lparam & 0xFFFF) as u32;
            if ev == win32::WM_LBUTTONUP {
                win32::ShowWindow(hwnd, win32::SW_SHOW);
                win32::ShowWindow(st.edit_hwnd, win32::SW_SHOW);
                let _ = win32::SetForegroundWindow(st.edit_hwnd);
                win32::SetFocus(st.edit_hwnd);
            } else if ev == win32::WM_RBUTTONUP {
                let mut pt = win32::POINT::default();
                win32::GetCursorPos(&mut pt);
                st.show_context_menu(pt.x, pt.y);
            }
            return 0;
        }
        win32::WM_MOUSEACTIVATE => {
            return win32::MA_NOACTIVATE;
        }
        win32::WM_NCHITTEST => {
            let mut pt = win32::POINT {
                x: (lparam & 0xFFFF) as i16 as i32,
                y: ((lparam >> 16) & 0xFFFF) as i16 as i32,
            };
            win32::ScreenToClient(hwnd, &mut pt);
            let lx = pt.x as f32 / st.scale;
            let ly = pt.y as f32 / st.scale;
            if st.hit_test(lx, ly) == Hit::None {
                return win32::HTTRANSPARENT;
            }
            return win32::HTCLIENT;
        }
        win32::WM_CTLCOLOREDIT => {
            let hdc = wparam as win32::HDC;
            win32::SetTextColor(hdc, st.palette.edit_fg_bgr);
            win32::SetBkColor(hdc, st.palette.edit_bg_bgr);
            return st.edit_bg_brush as isize;
        }
        win32::WM_TIMER => {
            if wparam == SMOKE_TIMER_ID {
                win32::KillTimer(hwnd, SMOKE_TIMER_ID);
                win32::PostMessageW(hwnd, win32::WM_CLOSE, 0, 0);
                return 0;
            }
            if wparam == SNAP_TIMER_ID {
                if let Some(anim) = st.snap_anim {
                    let t = (anim.started.elapsed().as_secs_f32() * 1000.0 / anim.duration_ms)
                        .clamp(0.0, 1.0);
                    let ease = 1.0 - (1.0 - t).powi(3);
                    st.win_x = anim.start_x
                        + ((anim.target_x - anim.start_x) as f32 * ease).round() as i32;
                    st.win_y = anim.start_y
                        + ((anim.target_y - anim.start_y) as f32 * ease).round() as i32;
                    win32::SetWindowPos(
                        hwnd,
                        win32::HWND_TOPMOST,
                        st.win_x,
                        st.win_y,
                        0,
                        0,
                        win32::SWP_NOSIZE | win32::SWP_NOACTIVATE,
                    );
                    st.sync_edit_position();
                    if t >= 1.0 {
                        st.win_x = anim.target_x;
                        st.win_y = anim.target_y;
                        st.snap_anim = None;
                        win32::KillTimer(hwnd, SNAP_TIMER_ID);
                    }
                } else {
                    win32::KillTimer(hwnd, SNAP_TIMER_ID);
                }
                return 0;
            }
            let fg = win32::GetForegroundWindow();
            if !fg.is_null() && !is_own_hwnd(fg) {
                LAST_EXTERNAL_FG_HWND.store(fg as isize, Ordering::Release);
            }
            st.poll_events();
            st.anim_tick = st.anim_tick.wrapping_add(1);
            let need_anim = matches!(st.phase, UiPhase::Connecting(_) | UiPhase::Live { .. })
                || (st.anim_tick % 3 == 0);
            if st.dirty || need_anim {
                st.render();
            }
            return 0;
        }
        win32::WM_MOUSEMOVE => {
            if !st.tracking_leave {
                let mut tme = win32::TRACKMOUSEEVENT {
                    cbSize: std::mem::size_of::<win32::TRACKMOUSEEVENT>() as u32,
                    dwFlags: win32::TME_LEAVE,
                    hwndTrack: hwnd,
                    dwHoverTime: 0,
                };
                win32::TrackMouseEvent(&mut tme);
                st.tracking_leave = true;
            }
            if st.dragging {
                let mut pt = win32::POINT::default();
                win32::GetCursorPos(&mut pt);
                let raw_x = st.drag_start_win.x + (pt.x - st.drag_start_cursor.x);
                let raw_y = st.drag_start_win.y + (pt.y - st.drag_start_cursor.y);
                let work = win32::work_area_for_point(pt.x, pt.y);
                let (nx, ny, snapped) = compute_drag_snap(raw_x, raw_y, work, st.scale);
                let snap_changed = snapped != st.snapped_during_drag;
                st.snapped_during_drag = snapped;
                st.win_x = nx;
                st.win_y = ny;
                win32::SetWindowPos(
                    hwnd,
                    win32::HWND_TOPMOST,
                    st.win_x,
                    st.win_y,
                    0,
                    0,
                    win32::SWP_NOSIZE | win32::SWP_NOACTIVATE,
                );
                st.sync_edit_position();
                if snap_changed {
                    st.render();
                }
                return 0;
            }
            let lx = (lparam & 0xFFFF) as i16 as f32 / st.scale;
            let ly = ((lparam >> 16) & 0xFFFF) as i16 as f32 / st.scale;
            let hit = st.hit_test(lx, ly);
            if hit != st.hover {
                st.hover = hit;
                st.render();
            }
            let cursor = match hit {
                Hit::Blossom
                | Hit::Reasoning
                | Hit::Mic
                | Hit::Action
                | Hit::Close
                | Hit::NoticeAction
                | Hit::NoticeDismiss
                | Hit::StatusBar => win32::IDC_HAND,
                Hit::InputArea => win32::IDC_IBEAM,
                _ => win32::IDC_ARROW,
            };
            win32::SetCursor(win32::LoadCursorW(ptr::null_mut(), cursor));
            return 0;
        }
        win32::WM_MOUSELEAVE => {
            st.tracking_leave = false;
            if st.hover != Hit::None {
                st.hover = Hit::None;
                st.render();
            }
            return 0;
        }
        win32::WM_LBUTTONDOWN => {
            let lx = (lparam & 0xFFFF) as i16 as f32 / st.scale;
            let ly = ((lparam >> 16) & 0xFFFF) as i16 as f32 / st.scale;
            match st.hit_test(lx, ly) {
                Hit::Close => {
                    win32::PostMessageW(hwnd, win32::WM_CLOSE, 0, 0);
                }
                Hit::Action => st.on_action_button(),
                Hit::Blossom => st.on_open_panel(),
                Hit::Reasoning => st.cycle_reasoning(),
                Hit::Mic => st.on_toggle_mic(),
                Hit::InputArea => {
                    st.edit_visible = true;
                    win32::ShowWindow(st.edit_hwnd, win32::SW_SHOW);
                    let _ = win32::SetForegroundWindow(st.edit_hwnd);
                    win32::SetFocus(st.edit_hwnd);
                    st.dirty = true;
                    st.render();
                }
                Hit::NoticeDismiss => {
                    match &mut st.phase {
                        UiPhase::Live {
                            safety_blocked,
                            stall_warning,
                            stall_dismissed,
                            elevation_warning,
                            elevation_dismissed,
                            ..
                        } => {
                            if safety_blocked.is_some() {
                                *safety_blocked = None;
                            } else if elevation_warning.is_some() {
                                *elevation_warning = None;
                                *elevation_dismissed = true;
                            } else if stall_warning.is_some() {
                                *stall_warning = None;
                                *stall_dismissed = true;
                            }
                        }
                        UiPhase::Finished(_) => {
                            st.phase = UiPhase::Idle;
                        }
                        _ => {}
                    }
                    st.dirty = true;
                    st.render();
                }
                Hit::NoticeAction => match &st.phase {
                    UiPhase::Error(_) => st.on_retry(),
                    UiPhase::Live { safety_blocked: Some(_), .. } => {
                        st.on_open_panel();
                    }
                    UiPhase::Live { elevation_warning: Some(_), .. } => {
                        st.on_relaunch_elevated();
                    }
                    UiPhase::Live { stall_warning: Some(_), .. } => {
                        st.on_reconnect_live();
                    }
                    UiPhase::Finished(_) => {
                        popups::open_feedback_window(st.shared.clone());
                    }
                    _ => {}
                },
                Hit::StatusBar => {
                    if matches!(st.phase, UiPhase::Live { safety_blocked: None, elevation_warning: None, stall_warning: None, .. }) {
                        popups::open_task_notes_window(st.shared.clone());
                    } else {
                        st.snap_anim = None;
                        win32::KillTimer(hwnd, SNAP_TIMER_ID);
                        st.dragging = true;
                        st.snapped_during_drag = false;
                        win32::GetCursorPos(&mut st.drag_start_cursor);
                        st.drag_start_win = win32::POINT {
                            x: st.win_x,
                            y: st.win_y,
                        };
                        win32::SetCapture(hwnd);
                    }
                }
                Hit::Drag => {
                    st.snap_anim = None;
                    win32::KillTimer(hwnd, SNAP_TIMER_ID);
                    st.dragging = true;
                    st.snapped_during_drag = false;
                    win32::GetCursorPos(&mut st.drag_start_cursor);
                    st.drag_start_win = win32::POINT {
                        x: st.win_x,
                        y: st.win_y,
                    };
                    win32::SetCapture(hwnd);
                }
                Hit::None => {}
            }
            return 0;
        }
        win32::WM_LBUTTONUP => {
            if st.dragging {
                st.dragging = false;
                let was_snapped = st.snapped_during_drag;
                st.snapped_during_drag = false;
                win32::ReleaseCapture();
                let mut pt = win32::POINT::default();
                win32::GetCursorPos(&mut pt);
                let work = win32::work_area_for_point(pt.x, pt.y);
                let (tx, ty) = compute_release_snap(st.win_x, st.win_y, work, st.scale);
                if tx != st.win_x || ty != st.win_y {
                    st.snap_anim = Some(SnapAnim {
                        start_x: st.win_x,
                        start_y: st.win_y,
                        target_x: tx,
                        target_y: ty,
                        started: std::time::Instant::now(),
                        duration_ms: 180.0,
                    });
                    win32::SetTimer(hwnd, SNAP_TIMER_ID, 12, ptr::null());
                }
                if was_snapped {
                    st.render();
                }
            }
            return 0;
        }
        win32::WM_RBUTTONUP => {
            let mut pt = win32::POINT::default();
            win32::GetCursorPos(&mut pt);
            st.show_context_menu(pt.x, pt.y);
            return 0;
        }
        win32::WM_LBUTTONDBLCLK => {
            let lx = (lparam & 0xFFFF) as i16 as f32 / st.scale;
            let ly = ((lparam >> 16) & 0xFFFF) as i16 as f32 / st.scale;
            if st.hit_test(lx, ly) == Hit::StatusBar {
                let _ = Command::new("notepad.exe").arg(logx::log_path()).spawn();
            }
            return 0;
        }
        win32::WM_CLOSE => {
            win32::KillTimer(hwnd, TIMER_ID);
            win32::KillTimer(hwnd, SNAP_TIMER_ID);
            st.remove_tray_icon();
            let _ = win32::UnregisterHotKey(hwnd, HOTKEY_ID);
            st.stop_session_internal();
            if !st.edit_hwnd.is_null() {
                win32::DestroyWindow(st.edit_hwnd);
                st.edit_hwnd = ptr::null_mut();
            }
            win32::DestroyWindow(hwnd);
            return 0;
        }
        win32::WM_DESTROY => {
            PILL_HWND_RAW.store(0, Ordering::Release);
            EDIT_HWND_RAW.store(0, Ordering::Release);
            win32::PostQuitMessage(0);
            return 0;
        }
        _ => {}
    }

    win32::DefWindowProcW(hwnd, msg, wparam, lparam)
}

fn format_live_rtt_badge(rtt_ms: f64) -> String {
    if rtt_ms > 0.5 && rtt_ms.is_finite() {
        format!("{:.0}ms", rtt_ms.min(9999.0))
    } else {
        "--ms".to_string()
    }
}

fn live_rtt_dot_color(rtt_ms: f64) -> (u8, u8, u8) {
    if !rtt_ms.is_finite() || rtt_ms <= 0.5 {
        (148, 163, 184) // Neutral slate while waiting for initial ICE RTT sample
    } else if rtt_ms < 160.0 {
        (52, 211, 153) // Healthy green
    } else if rtt_ms < 320.0 {
        (251, 191, 36) // Moderate amber
    } else {
        (255, 132, 135) // High latency coral
    }
}

fn shorten_error(msg: &str) -> String {
    let first_line = msg.lines().next().unwrap_or(msg).trim();
    if first_line.chars().count() > 44 {
        let mut s: String = first_line.chars().take(42).collect();
        s.push('…');
        s
    } else {
        first_line.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magnetic_snap_locks_to_corners_and_center_and_respects_work_area() {
        let work = win32::RECT {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1032, // excludes 48px taskbar
        };
        let scale = 1.0f32;
        let anchors = snap_anchors_for_work_area(work, scale);
        let [top_center, top_left, top_right, bot_left, bot_center, bot_right, screen_center] =
            anchors;

        // Top-left magnetic pull while dragging (within 36px)
        let (x, y, snapped) = compute_drag_snap(top_left.0 + 18, top_left.1 + 12, work, scale);
        assert!(snapped);
        assert_eq!((x, y), top_left);

        // Screen-center magnetic pull while dragging
        let (x, y, snapped) =
            compute_drag_snap(screen_center.0 - 20, screen_center.1 + 15, work, scale);
        assert!(snapped);
        assert_eq!((x, y), screen_center);

        // Release catch zone (within 76px) glides into bottom-right corner
        let (rx, ry) = compute_release_snap(bot_right.0 - 52, bot_right.1 - 38, work, scale);
        assert_eq!((rx, ry), bot_right);

        // Release catch zone glides into top-center and bottom-center
        assert_eq!(
            compute_release_snap(top_center.0 + 40, top_center.1 + 45, work, scale),
            top_center
        );
        assert_eq!(
            compute_release_snap(bot_center.0 - 30, bot_center.1 - 40, work, scale),
            bot_center
        );
        assert_eq!(
            compute_release_snap(top_right.0 - 40, top_right.1 + 35, work, scale),
            top_right
        );
        assert_eq!(
            compute_release_snap(bot_left.0 + 45, bot_left.1 - 35, work, scale),
            bot_left
        );

        // Free drop far from corners & center stays freely parked
        let free_x = top_left.0 + 260;
        let free_y = top_left.1 + 260;
        assert_eq!(compute_release_snap(free_x, free_y, work, scale), (free_x, free_y));

        // Bottom anchors stay cleanly above the taskbar work area bottom (including TaskPill)
        let bot_pill_bottom = bot_right.1 + (BOT_Y + BOT_H).round() as i32;
        assert!(bot_pill_bottom < work.bottom);
    }

    #[test]
    fn live_rtt_badge_always_formats_and_colors_latency() {
        assert_eq!(format_live_rtt_badge(0.0), "--ms");
        assert_eq!(format_live_rtt_badge(f64::NAN), "--ms");
        assert_eq!(format_live_rtt_badge(48.4), "48ms");
        assert_eq!(format_live_rtt_badge(245.7), "246ms");
        assert_eq!(format_live_rtt_badge(12000.0), "9999ms");

        assert_eq!(live_rtt_dot_color(0.0), (148, 163, 184));
        assert_eq!(live_rtt_dot_color(85.0), (52, 211, 153));
        assert_eq!(live_rtt_dot_color(210.0), (251, 191, 36));
        assert_eq!(live_rtt_dot_color(420.0), (255, 132, 135));
    }
}
