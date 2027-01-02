//! Multi-account CPA / Codex credential store, parser, OAuth refresh, live quota probe, and failover engine.
//!
//! Supported import formats:
//!   1. CLIProxyAPI (CPA) flat `codex-*.json` (`type: "codex"`, top-level `access_token`, `refresh_token`, `account_id`, `email`)
//!   2. Official Codex CLI nested `auth.json` (`tokens: { access_token, refresh_token, id_token, account_id }`)
//!   3. CPA `agent_identity` + `tokens` nested format
//!   4. JSON arrays (`[...]`), `{ "accounts": [...] }`, `{ "items": [...] }`, or NDJSON lines
//!   5. One-click scan of `~/.codex/auth.json`, `~/.cli-proxy-api/*.json`, or a custom directory

use crate::core::auth::{codex_auth_path, decode_jwt_claims, now_unix_secs, CodexAuth};
use crate::core::logx;
use crate::core::safety::ReviewBroker;
use crate::core::vfs::VfsStore;
use crate::net::signaling;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

const OPENAI_OAUTH_TOKEN_URL: &str = "https://auth.openai.com/oauth/token";
const CODEX_OAUTH_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
const WHAM_USAGE_URL: &str = "https://chatgpt.com/backend-api/wham/usage";
const COOLDOWN_429_SECS: u64 = 15 * 60;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub model: String,
    pub reasoning: String,
    pub fps: u32,
    pub enable_mic: bool,
    /// "failover" | "round_robin" | "pinned"
    pub strategy: String,
    pub active_account_id: Option<String>,
    pub proxy_override: Option<String>,
    pub auto_refresh: bool,
    pub panel_port: u16,
    pub debug_mode: bool,
    pub debug_dir: Option<String>,
    /// "openai_skydive" | "custom_lora"
    pub backend_mode: String,
    pub lora_endpoint: Option<String>,
    pub lora_api_key: Option<String>,
    pub lora_max_steps: u32,
    pub lora_step_delay_ms: u64,
    /// UI theme: "auto" | "dark" | "light"
    pub theme: String,
    /// High-risk audit guard policy: "high_risk" | "strict" | "server_only"
    pub safety_policy: String,
    /// Require explicit Tab/Click approval on `computer.confirm` instead of auto-elapsing timer
    pub confirm_explicit: bool,
    /// Global launcher hotkey: "ctrl+alt+space" | "ctrl+shift+space" | "ctrl+space" | "none"
    pub launcher_hotkey: String,
    /// Play subtle audio chimes on start / stop / high-risk audit alert
    pub sound_effects: bool,
    /// Render visual click-ripples & CUA pointer overlay during remote execution
    pub show_cua_cursor: bool,
    /// Render DrawingScene & RasterInk annotations on screen
    pub show_annotations: bool,
    /// Allow screen annotations to remain visible in capture (`WDA_NONE`, matching official Skydive)
    pub annotations_in_capture: bool,
    /// Enable official Skydive native Client-Side Task Memory protocol (Beta)
    pub task_memory_enabled: bool,
    /// Bidirectionally share official Skydive's `primary.sqlite3` (v4) for the bound account
    #[serde(default = "default_true")]
    pub share_official_skydive_db: bool,
    /// Optional explicit path to official Skydive `primary.sqlite3` (`None` = auto-detect)
    #[serde(default)]
    pub official_skydive_db_path: Option<String>,
    /// SHA-256 `namespace_for_auth` bound to the shared official Skydive DB (prevents multi-account mixups)
    #[serde(default)]
    pub official_skydive_account_key: Option<String>,
    /// Automatically inherit plaintext task history & handoff notes when running under a different account
    #[serde(default = "default_true")]
    pub inherit_memory_on_switch: bool,
    /// Optional memory inheritance source (`None` = auto-pick richest archive, `"official"` = official Skydive DB, or a 64-hex account memory key)
    #[serde(default)]
    pub memory_source_account_key: Option<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            model: "sd-fast".to_string(),
            reasoning: "low".to_string(),
            fps: 8,
            enable_mic: true,
            strategy: "failover".to_string(),
            active_account_id: None,
            proxy_override: None,
            auto_refresh: true,
            panel_port: 17891,
            debug_mode: true,
            debug_dir: None,
            backend_mode: "openai_skydive".to_string(),
            lora_endpoint: None,
            lora_api_key: None,
            lora_max_steps: 20,
            lora_step_delay_ms: 650,
            theme: "dark".to_string(),
            safety_policy: "high_risk".to_string(),
            confirm_explicit: false,
            launcher_hotkey: "ctrl+alt+space".to_string(),
            sound_effects: true,
            show_cua_cursor: true,
            show_annotations: true,
            annotations_in_capture: true,
            task_memory_enabled: true,
            share_official_skydive_db: true,
            official_skydive_db_path: None,
            official_skydive_account_key: None,
            inherit_memory_on_switch: true,
            memory_source_account_key: None,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AccountQuota {
    pub allowed: bool,
    pub limit_reached: bool,
    pub primary_used_percent: Option<f64>,
    pub primary_reset_after_secs: Option<u64>,
    pub secondary_used_percent: Option<f64>,
    pub secondary_reset_after_secs: Option<u64>,
    pub checked_at_unix: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredAccount {
    pub id: String,
    pub label: String,
    pub email: Option<String>,
    pub account_id: Option<String>,
    pub plan_type: Option<String>,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    pub exp_unix: Option<u64>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub source: String,
    pub added_at_unix: u64,
    pub last_refresh_unix: Option<u64>,
    pub last_used_unix: Option<u64>,
    pub cooldown_until_unix: Option<u64>,
    pub last_error: Option<String>,
    pub quota: Option<AccountQuota>,
}

fn default_true() -> bool {
    true
}

impl StoredAccount {
    pub fn to_codex_auth(&self) -> CodexAuth {
        CodexAuth {
            access_token: self.access_token.clone(),
            account_id: self.account_id.clone(),
            plan_type: self.plan_type.clone(),
            exp_unix: self.exp_unix,
            email: self.email.clone(),
        }
    }

    pub fn display_name(&self) -> String {
        if let Some(ref e) = self.email {
            if !e.trim().is_empty() {
                return e.clone();
            }
        }
        if !self.label.trim().is_empty() {
            return self.label.clone();
        }
        self.account_id
            .as_deref()
            .map(|a| a.chars().take(12).collect())
            .unwrap_or_else(|| self.id.clone())
    }

    pub fn is_in_cooldown(&self, now: u64) -> bool {
        self.cooldown_until_unix.map(|t| t > now).unwrap_or(false)
    }

    pub fn is_expired(&self, now: u64) -> bool {
        self.exp_unix.map(|e| e <= now + 30).unwrap_or(false)
    }

    pub fn is_expiring_soon(&self, now: u64) -> bool {
        self.exp_unix
            .map(|e| e > now + 30 && e <= now + 3600)
            .unwrap_or(false)
    }

    pub fn status_tag(&self, now: u64) -> &'static str {
        if !self.enabled {
            return "disabled";
        }
        if self.is_in_cooldown(now) {
            return "cooldown";
        }
        if let Some(ref q) = self.quota {
            if q.limit_reached || !q.allowed {
                return "quota_full";
            }
        }
        if self.is_expired(now) {
            return "expired";
        }
        if self.is_expiring_soon(now) {
            return "expiring";
        }
        "ready"
    }

    pub fn memory_key(&self) -> String {
        crate::core::task_memory::namespace_for_auth(&self.to_codex_auth())
    }

    pub fn to_public_view(&self, is_active: bool, now: u64) -> PublicAccountView {
        PublicAccountView {
            id: self.id.clone(),
            label: self.display_name(),
            email: self.email.clone(),
            account_id: self.account_id.clone(),
            plan_type: self.plan_type.clone(),
            token_preview: mask_token(&self.access_token),
            has_refresh_token: self
                .refresh_token
                .as_deref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false),
            exp_unix: self.exp_unix,
            enabled: self.enabled,
            source: self.source.clone(),
            added_at_unix: self.added_at_unix,
            last_refresh_unix: self.last_refresh_unix,
            last_used_unix: self.last_used_unix,
            cooldown_until_unix: self.cooldown_until_unix,
            last_error: self.last_error.clone(),
            quota: self.quota.clone(),
            is_active,
            status: self.status_tag(now).to_string(),
            memory_key: self.memory_key(),
        }
    }
}

/// Sanitized account projection returned by the local Web API (NEVER includes plaintext tokens).
#[derive(Clone, Debug, Serialize)]
pub struct PublicAccountView {
    pub id: String,
    pub label: String,
    pub email: Option<String>,
    pub account_id: Option<String>,
    pub plan_type: Option<String>,
    pub token_preview: String,
    pub has_refresh_token: bool,
    pub exp_unix: Option<u64>,
    pub enabled: bool,
    pub source: String,
    pub added_at_unix: u64,
    pub last_refresh_unix: Option<u64>,
    pub last_used_unix: Option<u64>,
    pub cooldown_until_unix: Option<u64>,
    pub last_error: Option<String>,
    pub quota: Option<AccountQuota>,
    pub is_active: bool,
    pub status: String,
    pub memory_key: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct LiveSessionStatus {
    pub state: String,
    pub active_account: Option<String>,
    pub session_id: Option<String>,
    pub rtt_ms: f64,
    pub last_action: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ImportSummary {
    pub imported: usize,
    pub updated: usize,
    pub skipped: usize,
    pub warnings: Vec<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct PersistedAccounts {
    accounts: Vec<StoredAccount>,
    #[serde(default)]
    rr_cursor: usize,
}

pub struct AccountStore {
    data_dir: PathBuf,
    accounts: Vec<StoredAccount>,
    rr_cursor: usize,
    settings: AppSettings,
}

pub struct SharedAppState {
    pub store: Mutex<AccountStore>,
    pub live: Mutex<LiveSessionStatus>,
    pub panel_url: Mutex<Option<String>>,
    pub vfs: Mutex<VfsStore>,
    pub reviews: Arc<ReviewBroker>,
    pub ui_actions: Mutex<VecDeque<String>>,
    pub pending_prompts: Mutex<VecDeque<String>>,
}

impl SharedAppState {
    pub fn load_or_init() -> Self {
        let mut store = AccountStore::load_or_init();
        store.bootstrap_default_codex_if_empty();
        let data_dir = store.data_dir().to_path_buf();
        let vfs = VfsStore::load_from_dir(data_dir);
        Self {
            store: Mutex::new(store),
            live: Mutex::new(LiveSessionStatus {
                state: "Idle".to_string(),
                ..Default::default()
            }),
            panel_url: Mutex::new(None),
            vfs: Mutex::new(vfs),
            reviews: Arc::new(ReviewBroker::new()),
            ui_actions: Mutex::new(VecDeque::new()),
            pending_prompts: Mutex::new(VecDeque::new()),
        }
    }

    pub fn push_prompt_inject(&self, prompt: impl Into<String>) {
        if let Ok(mut q) = self.pending_prompts.lock() {
            if q.len() < 8 {
                q.push_back(prompt.into());
            }
        }
        self.push_ui_action("steer_or_start_prompt");
    }

    pub fn drain_prompt_inject(&self) -> Vec<String> {
        if let Ok(mut q) = self.pending_prompts.lock() {
            q.drain(..).collect()
        } else {
            Vec::new()
        }
    }

    pub fn push_ui_action(&self, action: impl Into<String>) {
        if let Ok(mut q) = self.ui_actions.lock() {
            if q.len() < 32 {
                q.push_back(action.into());
            }
        }
    }

    pub fn drain_ui_actions(&self) -> Vec<String> {
        if let Ok(mut q) = self.ui_actions.lock() {
            q.drain(..).collect()
        } else {
            Vec::new()
        }
    }

    pub fn set_live_status(&self, state: &str, acct: Option<String>, sid: Option<String>) {
        if let Ok(mut g) = self.live.lock() {
            g.state = state.to_string();
            if acct.is_some() {
                g.active_account = acct;
            }
            if sid.is_some() {
                g.session_id = sid;
            }
            if state == "Idle" || state == "Stopped" || state == "Done" {
                g.rtt_ms = 0.0;
            }
        }
    }

    pub fn update_live_metrics(&self, rtt_ms: Option<f64>, action: Option<String>) {
        if let Ok(mut g) = self.live.lock() {
            if let Some(r) = rtt_ms {
                g.rtt_ms = r;
            }
            if let Some(a) = action {
                g.last_action = Some(a);
            }
        }
    }

    pub fn panel_url(&self) -> Option<String> {
        self.panel_url.lock().ok().and_then(|g| g.clone())
    }
}

pub fn opendive_data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("OPENDIVE_HOME") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            return PathBuf::from(appdata).join("OpenDive");
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        return PathBuf::from(profile).join(".opendive");
    }
    PathBuf::from(".opendive")
}

impl AccountStore {
    pub fn load_or_init() -> Self {
        Self::load_from_dir(opendive_data_dir())
    }

    pub fn load_from_dir(data_dir: PathBuf) -> Self {
        let accounts_path = data_dir.join("accounts.json");
        let settings_path = data_dir.join("settings.json");

        let persisted: PersistedAccounts = fs::read_to_string(&accounts_path)
            .ok()
            .and_then(|s| {
                let trimmed = s.trim_start_matches('\u{feff}').trim();
                if trimmed.is_empty() {
                    return None;
                }
                match serde_json::from_str(trimmed) {
                    Ok(v) => Some(v),
                    Err(e) => {
                        logx::warn("ACCT", &format!("Failed parsing accounts.json: {}", e));
                        None
                    }
                }
            })
            .unwrap_or_default();

        let settings: AppSettings = fs::read_to_string(&settings_path)
            .ok()
            .and_then(|s| {
                let trimmed = s.trim_start_matches('\u{feff}').trim();
                if trimmed.is_empty() {
                    return None;
                }
                match serde_json::from_str(trimmed) {
                    Ok(v) => Some(v),
                    Err(e) => {
                        logx::warn("ACCT", &format!("Failed parsing settings.json: {}", e));
                        None
                    }
                }
            })
            .unwrap_or_default();

        Self {
            data_dir,
            accounts: persisted.accounts,
            rr_cursor: persisted.rr_cursor,
            settings,
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn settings(&self) -> AppSettings {
        self.settings.clone()
    }

    pub fn update_settings(&mut self, mut next: AppSettings) -> Result<AppSettings, String> {
        next.fps = next.fps.clamp(1, 30);
        if !matches!(
            next.reasoning.as_str(),
            "none" | "minimal" | "xlow" | "low" | "medium" | "high" | "xhigh" | "max"
        ) {
            next.reasoning = "low".to_string();
        }
        if !matches!(next.theme.as_str(), "auto" | "dark" | "light") {
            next.theme = "dark".to_string();
        }
        if !matches!(
            next.safety_policy.as_str(),
            "high_risk" | "strict" | "server_only"
        ) {
            next.safety_policy = "high_risk".to_string();
        }
        if !matches!(
            next.launcher_hotkey.as_str(),
            "ctrl+alt+space" | "ctrl+shift+space" | "ctrl+space" | "none"
        ) {
            next.launcher_hotkey = "ctrl+alt+space".to_string();
        }
        if !matches!(
            next.strategy.as_str(),
            "failover" | "round_robin" | "pinned"
        ) {
            next.strategy = "failover".to_string();
        }
        if next.model.trim().is_empty() {
            next.model = "sd-fast".to_string();
        }
        next.proxy_override = next
            .proxy_override
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        next.debug_dir = next
            .debug_dir
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if !matches!(
            next.backend_mode.as_str(),
            "openai_skydive" | "webrtc_lora" | "custom_lora"
        ) {
            next.backend_mode = "openai_skydive".to_string();
        }
        next.lora_endpoint = next
            .lora_endpoint
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty());
        next.lora_api_key = next
            .lora_api_key
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        next.lora_max_steps = next.lora_max_steps.clamp(1, 100);
        next.lora_step_delay_ms = next.lora_step_delay_ms.clamp(100, 10_000);
        if next.panel_port == 0 {
            next.panel_port = self.settings.panel_port;
        }
        if next.active_account_id.is_none() {
            next.active_account_id = self.settings.active_account_id.clone();
        }
        next.memory_source_account_key = next
            .memory_source_account_key
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != "auto");
        self.settings = next;
        self.save_settings()?;
        Ok(self.settings.clone())
    }

    /// Auto-binds the first connected account's memory namespace when sharing official
    /// Skydive's `primary.sqlite3` by default, preventing multi-account cross-writes.
    pub fn ensure_official_skydive_account_key(&mut self, key: &str) {
        let trimmed = key.trim();
        if trimmed.is_empty() || !self.settings.share_official_skydive_db {
            return;
        }
        let already_bound = self
            .settings
            .official_skydive_account_key
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if !already_bound {
            self.settings.official_skydive_account_key = Some(trimmed.to_string());
            let _ = self.save_settings();
        }
    }

    fn save_accounts(&self) -> Result<(), String> {
        fs::create_dir_all(&self.data_dir).map_err(|e| {
            format!(
                "Failed creating data dir {}: {}",
                self.data_dir.display(),
                e
            )
        })?;
        let payload = PersistedAccounts {
            accounts: self.accounts.clone(),
            rr_cursor: self.rr_cursor,
        };
        let json_str = serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("Serialize accounts failed: {}", e))?;
        fs::write(self.data_dir.join("accounts.json"), json_str)
            .map_err(|e| format!("Write accounts.json failed: {}", e))
    }

    fn save_settings(&self) -> Result<(), String> {
        fs::create_dir_all(&self.data_dir).map_err(|e| {
            format!(
                "Failed creating data dir {}: {}",
                self.data_dir.display(),
                e
            )
        })?;
        let json_str = serde_json::to_string_pretty(&self.settings)
            .map_err(|e| format!("Serialize settings failed: {}", e))?;
        fs::write(self.data_dir.join("settings.json"), json_str)
            .map_err(|e| format!("Write settings.json failed: {}", e))
    }

    /// On first launch with an empty pool, silently bootstrap from `~/.codex/auth.json` if present.
    pub fn bootstrap_default_codex_if_empty(&mut self) {
        if !self.accounts.is_empty() {
            return;
        }
        if let Ok(path) = codex_auth_path() {
            if let Ok(raw) = fs::read_to_string(&path) {
                let res = self.import_raw_text(&raw, "codex-auth");
                if res.imported > 0 {
                    logx::info(
                        "ACCT",
                        &format!(
                            "Auto-imported default Codex account from {}",
                            path.display()
                        ),
                    );
                }
            }
        }
    }

    pub fn list_public(&self) -> Vec<PublicAccountView> {
        let now = now_unix_secs();
        let active_id = self.effective_active_id();
        let mut base_counts: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        for a in &self.accounts {
            let key = a.display_name().to_ascii_lowercase();
            *base_counts.entry(key).or_insert(0) += 1;
        }
        let bound_key = self
            .settings
            .official_skydive_account_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        self.accounts
            .iter()
            .map(|a| {
                let mut view =
                    a.to_public_view(active_id.as_deref() == Some(a.id.as_str()), now);
                let dup = base_counts
                    .get(&view.label.to_ascii_lowercase())
                    .copied()
                    .unwrap_or(0)
                    > 1;
                if dup {
                    let short_ws: String = a
                        .account_id
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or(&a.id)
                        .chars()
                        .take(8)
                        .collect();
                    let is_primary = self.settings.share_official_skydive_db
                        && bound_key.is_some_and(|bk| bk == view.memory_key);
                    view.label = if is_primary {
                        format!("{} [{}·主库]", view.label, short_ws)
                    } else {
                        format!("{} [{}]", view.label, short_ws)
                    };
                }
                view
            })
            .collect()
    }

    pub fn display_label_for(&self, id: &str) -> Option<String> {
        self.list_public()
            .into_iter()
            .find(|a| a.id == id)
            .map(|a| a.label)
    }

    pub fn get_account(&self, id: &str) -> Option<StoredAccount> {
        self.accounts.iter().find(|a| a.id == id).cloned()
    }

    pub fn effective_active_id(&self) -> Option<String> {
        if let Some(ref id) = self.settings.active_account_id {
            if self.accounts.iter().any(|a| a.id == *id) {
                return Some(id.clone());
            }
        }
        self.accounts
            .iter()
            .find(|a| a.enabled)
            .or_else(|| self.accounts.first())
            .map(|a| a.id.clone())
    }

    pub fn set_active(&mut self, id: &str) -> Result<(), String> {
        if !self.accounts.iter().any(|a| a.id == id) {
            return Err("Account not found".to_string());
        }
        self.settings.active_account_id = Some(id.to_string());
        self.save_settings()
    }

    /// Switches the active account for 1-click account switching: ensures the target account is
    /// enabled, clears stale rate-limit cooldown / error markers so it is attempted first, and
    /// persists both `accounts.json` and `settings.json`.
    pub fn switch_active(&mut self, id: &str) -> Result<StoredAccount, String> {
        let acct = self
            .accounts
            .iter_mut()
            .find(|a| a.id == id)
            .ok_or_else(|| "Account not found".to_string())?;
        acct.enabled = true;
        acct.cooldown_until_unix = None;
        acct.last_error = None;
        let cloned = acct.clone();
        self.settings.active_account_id = Some(id.to_string());
        self.save_accounts()?;
        self.save_settings()?;
        Ok(cloned)
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> Result<(), String> {
        let acct = self
            .accounts
            .iter_mut()
            .find(|a| a.id == id)
            .ok_or_else(|| "Account not found".to_string())?;
        acct.enabled = enabled;
        if enabled {
            acct.cooldown_until_unix = None;
        }
        self.save_accounts()
    }

    pub fn delete_account(&mut self, id: &str) -> Result<(), String> {
        let before = self.accounts.len();
        self.accounts.retain(|a| a.id != id);
        if self.accounts.len() == before {
            return Err("Account not found".to_string());
        }
        if self.settings.active_account_id.as_deref() == Some(id) {
            self.settings.active_account_id = self.accounts.first().map(|a| a.id.clone());
            let _ = self.save_settings();
        }
        self.save_accounts()
    }

    /// Returns candidate accounts ordered by the configured routing strategy (`failover`, `round_robin`, `pinned`).
    pub fn select_candidates(&mut self) -> Vec<StoredAccount> {
        let now = now_unix_secs();
        let enabled: Vec<StoredAccount> = self
            .accounts
            .iter()
            .filter(|a| a.enabled)
            .cloned()
            .collect();
        if enabled.is_empty() {
            return Vec::new();
        }

        let healthy: Vec<StoredAccount> = enabled
            .iter()
            .filter(|a| {
                !a.is_in_cooldown(now)
                    && a.quota
                        .as_ref()
                        .map(|q| q.allowed && !q.limit_reached)
                        .unwrap_or(true)
            })
            .cloned()
            .collect();

        let pool = if healthy.is_empty() { enabled } else { healthy };

        match self.settings.strategy.as_str() {
            "pinned" => {
                if let Some(ref aid) = self.settings.active_account_id {
                    if let Some(found) = self.accounts.iter().find(|a| a.id == *aid && a.enabled) {
                        return vec![found.clone()];
                    }
                }
                pool.into_iter().take(1).collect()
            }
            "round_robin" => {
                let n = pool.len();
                let start = self.rr_cursor % n;
                self.rr_cursor = (start + 1) % n;
                let _ = self.save_accounts();
                let mut ordered = Vec::with_capacity(n);
                for i in 0..n {
                    ordered.push(pool[(start + i) % n].clone());
                }
                ordered
            }
            _ => {
                // "failover": active account first, then remaining healthy accounts
                let mut ordered = Vec::with_capacity(pool.len());
                if let Some(ref aid) = self.settings.active_account_id {
                    if let Some(pos) = pool.iter().position(|a| a.id == *aid) {
                        ordered.push(pool[pos].clone());
                    }
                }
                for a in pool {
                    if !ordered.iter().any(|x| x.id == a.id) {
                        ordered.push(a);
                    }
                }
                ordered
            }
        }
    }

    pub fn mark_used(&mut self, id: &str) {
        let now = now_unix_secs();
        if let Some(a) = self.accounts.iter_mut().find(|a| a.id == id) {
            a.last_used_unix = Some(now);
            a.last_error = None;
            let _ = self.save_accounts();
        }
    }

    pub fn mark_rate_limited(&mut self, id: &str, msg: &str) {
        let now = now_unix_secs();
        if let Some(a) = self.accounts.iter_mut().find(|a| a.id == id) {
            a.cooldown_until_unix = Some(now + COOLDOWN_429_SECS);
            a.last_error = Some(msg.to_string());
            let _ = self.save_accounts();
        }
    }

    pub fn mark_error(&mut self, id: &str, msg: &str) {
        if let Some(a) = self.accounts.iter_mut().find(|a| a.id == id) {
            a.last_error = Some(msg.to_string());
            let _ = self.save_accounts();
        }
    }

    pub fn apply_refreshed_tokens(
        &mut self,
        id: &str,
        access_token: String,
        new_refresh_token: Option<String>,
        new_id_token: Option<String>,
    ) -> Result<StoredAccount, String> {
        let now = now_unix_secs();
        let acct = self
            .accounts
            .iter_mut()
            .find(|a| a.id == id)
            .ok_or_else(|| "Account not found".to_string())?;
        let at_claims = decode_jwt_claims(&access_token);
        let id_claims = new_id_token
            .as_deref()
            .map(decode_jwt_claims)
            .unwrap_or_default();

        acct.access_token = access_token;
        if let Some(rt) = new_refresh_token.filter(|s| !s.trim().is_empty()) {
            acct.refresh_token = Some(rt);
        }
        if let Some(idt) = new_id_token.filter(|s| !s.trim().is_empty()) {
            acct.id_token = Some(idt);
        }
        acct.exp_unix = at_claims.exp_unix.or(acct.exp_unix);
        acct.plan_type = at_claims
            .plan_type
            .or(id_claims.plan_type)
            .or_else(|| acct.plan_type.clone());
        acct.email = id_claims
            .email
            .or(at_claims.email)
            .or_else(|| acct.email.clone());
        acct.account_id = at_claims
            .account_id
            .or(id_claims.account_id)
            .or_else(|| acct.account_id.clone());
        acct.last_refresh_unix = Some(now);
        acct.cooldown_until_unix = None;
        acct.last_error = None;
        let cloned = acct.clone();
        self.save_accounts()?;
        Ok(cloned)
    }

    pub fn apply_quota(
        &mut self,
        id: &str,
        quota: AccountQuota,
        plan_type: Option<String>,
        email: Option<String>,
        account_id: Option<String>,
    ) -> Result<(), String> {
        let acct = self
            .accounts
            .iter_mut()
            .find(|a| a.id == id)
            .ok_or_else(|| "Account not found".to_string())?;
        if let Some(p) = plan_type.filter(|s| !s.trim().is_empty()) {
            acct.plan_type = Some(p);
        }
        if let Some(e) = email.filter(|s| !s.trim().is_empty()) {
            acct.email = Some(e);
        }
        if let Some(aid) = account_id.filter(|s| !s.trim().is_empty()) {
            acct.account_id = Some(aid);
        }
        acct.quota = Some(quota);
        acct.last_error = None;
        self.save_accounts()
    }

    pub fn import_raw_text(&mut self, raw: &str, source_hint: &str) -> ImportSummary {
        let (parsed, warnings, skipped) = parse_cpa_or_codex_text(raw, source_hint);
        let mut summary = ImportSummary {
            imported: 0,
            updated: 0,
            skipped,
            warnings,
        };
        for cand in parsed {
            if self.upsert_account(cand) {
                summary.updated += 1;
            } else {
                summary.imported += 1;
            }
        }
        if summary.imported > 0 || summary.updated > 0 {
            if self.settings.active_account_id.is_none() {
                self.settings.active_account_id = self.accounts.first().map(|a| a.id.clone());
                let _ = self.save_settings();
            }
            let _ = self.save_accounts();
        }
        summary
    }

    /// Scans `~/.codex/auth.json`, `~/.cli-proxy-api/*.json`, and an optional custom directory.
    pub fn scan_local_credentials(&mut self, custom_dir: Option<&str>) -> ImportSummary {
        let mut total = ImportSummary::default();
        let mut files: Vec<(PathBuf, String)> = Vec::new();

        if let Ok(codex_p) = codex_auth_path() {
            if codex_p.exists() {
                files.push((codex_p, "codex-auth".to_string()));
            }
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let cpa_dir = PathBuf::from(&profile).join(".cli-proxy-api");
            collect_json_files(&cpa_dir, "cpa-dir", &mut files);
        }
        if let Some(dir) = custom_dir.map(|s| s.trim()).filter(|s| !s.is_empty()) {
            let p = PathBuf::from(dir);
            if p.is_file() {
                files.push((p, "custom-file".to_string()));
            } else if p.is_dir() {
                collect_json_files(&p, "custom-dir", &mut files);
            } else {
                total
                    .warnings
                    .push(format!("Path does not exist: {}", p.display()));
            }
        }

        for (path, src) in files {
            match fs::read_to_string(&path) {
                Ok(raw) => {
                    let hint = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| format!("{}:{}", src, n))
                        .unwrap_or(src);
                    let sub = self.import_raw_text(&raw, &hint);
                    total.imported += sub.imported;
                    total.updated += sub.updated;
                    total.skipped += sub.skipped;
                    for w in sub.warnings {
                        total.warnings.push(format!(
                            "{}: {}",
                            path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
                            w
                        ));
                    }
                }
                Err(e) => {
                    total.skipped += 1;
                    total
                        .warnings
                        .push(format!("Failed reading {}: {}", path.display(), e));
                }
            }
        }
        total
    }

    /// Returns `true` if an existing account was updated, `false` if newly inserted.
    fn upsert_account(&mut self, mut incoming: StoredAccount) -> bool {
        let existing_idx = self.accounts.iter().position(|a| {
            match (&a.account_id, &incoming.account_id) {
                (Some(a1), Some(a2)) if !a1.is_empty() && !a2.is_empty() => {
                    return a1 == a2;
                }
                _ => {}
            }
            if let (Some(e1), Some(e2)) = (&a.email, &incoming.email) {
                if !e1.is_empty() && e1.eq_ignore_ascii_case(e2) {
                    return true;
                }
            }
            !a.access_token.is_empty() && a.access_token == incoming.access_token
        });

        if let Some(idx) = existing_idx {
            let ex = &mut self.accounts[idx];
            if !incoming.access_token.is_empty() {
                ex.access_token = incoming.access_token;
            }
            if incoming
                .refresh_token
                .as_deref()
                .map(|s| !s.is_empty())
                .unwrap_or(false)
            {
                ex.refresh_token = incoming.refresh_token;
            }
            if incoming
                .id_token
                .as_deref()
                .map(|s| !s.is_empty())
                .unwrap_or(false)
            {
                ex.id_token = incoming.id_token;
            }
            if incoming.email.is_some() {
                ex.email = incoming.email;
            }
            if incoming.account_id.is_some() {
                ex.account_id = incoming.account_id;
            }
            if incoming.plan_type.is_some() {
                ex.plan_type = incoming.plan_type;
            }
            if incoming.exp_unix.is_some() {
                ex.exp_unix = incoming.exp_unix;
            }
            if !incoming.label.is_empty() {
                ex.label = incoming.label;
            }
            ex.source = incoming.source;
            ex.cooldown_until_unix = None;
            ex.last_error = None;
            true
        } else {
            if incoming.id.is_empty() {
                incoming.id = format!("acc_{}", &Uuid::new_v4().simple().to_string()[..10]);
            }
            self.accounts.push(incoming);
            false
        }
    }
}

fn collect_json_files(dir: &Path, src: &str, out: &mut Vec<(PathBuf, String)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file()
            && p.extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("json"))
                .unwrap_or(false)
        {
            out.push((p, src.to_string()));
        }
    }
}

/// Parses single JSON, JSON arrays, wrapper objects (`accounts`/`items`), or NDJSON into `StoredAccount`s.
pub fn parse_cpa_or_codex_text(
    raw: &str,
    source_hint: &str,
) -> (Vec<StoredAccount>, Vec<String>, usize) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (Vec::new(), vec!["Empty input".to_string()], 0);
    }

    let mut values: Vec<Value> = Vec::new();
    let mut warnings = Vec::new();
    let mut skipped = 0usize;

    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        expand_json_value(v, &mut values);
    } else {
        // Fallback: NDJSON (one JSON object per line)
        for (line_no, line) in trimmed.lines().enumerate() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            match serde_json::from_str::<Value>(l) {
                Ok(v) => expand_json_value(v, &mut values),
                Err(e) => {
                    skipped += 1;
                    warnings.push(format!("Line {} invalid JSON: {}", line_no + 1, e));
                }
            }
        }
    }

    if values.is_empty() {
        if warnings.is_empty() {
            warnings.push("Invalid JSON payload".to_string());
        }
        return (Vec::new(), warnings, skipped.max(1));
    }

    let mut parsed = Vec::new();
    for val in values {
        match parse_single_credential(&val, source_hint) {
            Ok(acc) => parsed.push(acc),
            Err(reason) => {
                skipped += 1;
                warnings.push(reason);
            }
        }
    }

    (parsed, warnings, skipped)
}

fn expand_json_value(v: Value, out: &mut Vec<Value>) {
    match v {
        Value::Array(arr) => {
            for item in arr {
                expand_json_value(item, out);
            }
        }
        Value::Object(ref map) => {
            if let Some(Value::Array(arr)) = map.get("accounts").or_else(|| map.get("items")) {
                for item in arr {
                    out.push(item.clone());
                }
            } else {
                out.push(v);
            }
        }
        _ => {}
    }
}

fn parse_single_credential(v: &Value, source_hint: &str) -> Result<StoredAccount, String> {
    let obj = v
        .as_object()
        .ok_or_else(|| "Credential entry is not a JSON object".to_string())?;

    // Ignore non-Codex CPA credential files (e.g. claude / gemini / antigravity)
    if let Some(ty) = obj.get("type").and_then(|x| x.as_str()) {
        let low = ty.trim().to_ascii_lowercase();
        if !matches!(
            low.as_str(),
            "" | "codex" | "openai" | "chatgpt" | "skydive"
        ) {
            return Err(format!("Skipped non-Codex provider (type={})", ty));
        }
    }

    let tokens_obj = obj.get("tokens").and_then(|x| x.as_object());
    let agent_obj = obj.get("agent_identity").and_then(|x| x.as_object());

    let pick_str = |key: &str| -> Option<String> {
        tokens_obj
            .and_then(|m| m.get(key))
            .or_else(|| obj.get(key))
            .or_else(|| agent_obj.and_then(|m| m.get(key)))
            .and_then(|x| x.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    let access_token = pick_str("access_token").unwrap_or_default();
    let refresh_token = pick_str("refresh_token");
    let id_token = pick_str("id_token");

    if access_token.is_empty() && refresh_token.is_none() {
        if obj.get("session_token").is_some() {
            return Err(
                "Only session_token found without access_token/refresh_token; export Codex OAuth tokens first."
                    .to_string(),
            );
        }
        return Err("Missing access_token and refresh_token".to_string());
    }

    let at_claims = if !access_token.is_empty() {
        decode_jwt_claims(&access_token)
    } else {
        Default::default()
    };
    let id_claims = id_token
        .as_deref()
        .map(decode_jwt_claims)
        .unwrap_or_default();

    let email = pick_str("email").or(id_claims.email).or(at_claims.email);
    let account_id = pick_str("account_id")
        .or_else(|| pick_str("chatgpt_account_id"))
        .or(at_claims.account_id)
        .or(id_claims.account_id);
    let plan_type = pick_str("plan_type")
        .or(at_claims.plan_type)
        .or(id_claims.plan_type);
    let exp_unix = at_claims.exp_unix;

    let label = pick_str("label")
        .or_else(|| pick_str("name"))
        .or_else(|| email.clone())
        .or_else(|| {
            account_id
                .as_deref()
                .map(|a| format!("codex-{}", &a[..a.len().min(8)]))
        })
        .unwrap_or_else(|| source_hint.to_string());

    Ok(StoredAccount {
        id: format!("acc_{}", &Uuid::new_v4().simple().to_string()[..10]),
        label,
        email,
        account_id,
        plan_type,
        access_token,
        refresh_token,
        id_token,
        exp_unix,
        enabled: true,
        source: source_hint.to_string(),
        added_at_unix: now_unix_secs(),
        last_refresh_unix: None,
        last_used_unix: None,
        cooldown_until_unix: None,
        last_error: None,
        quota: None,
    })
}

pub fn mask_token(tok: &str) -> String {
    let chars: Vec<char> = tok.chars().collect();
    if chars.len() <= 12 {
        return "***".to_string();
    }
    let head: String = chars[..6].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{}…{}", head, tail)
}

/// Refreshes a Codex OAuth credential via `https://auth.openai.com/oauth/token` (handles token rotation).
pub async fn refresh_oauth_token(
    refresh_token: &str,
    proxy_override: Option<&str>,
) -> Result<(String, Option<String>, Option<String>), String> {
    let body = json!({
        "client_id": CODEX_OAUTH_CLIENT_ID,
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
    });

    let routes = signaling::build_route_plan(proxy_override);
    let mut last_err = String::new();

    for (label, px_url, conn_s, tot_s, h1_only) in routes {
        let client = match signaling::build_http_client(px_url.as_deref(), conn_s, tot_s, h1_only) {
            Ok(c) => c,
            Err(e) => {
                last_err = e;
                continue;
            }
        };

        match client
            .post(OPENAI_OAUTH_TOKEN_URL)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .json(&body)
            .send()
            .await
        {
            Ok(resp) => {
                let status = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                if status.is_success() {
                    let parsed: Value = serde_json::from_str(&txt)
                        .map_err(|e| format!("Invalid OAuth refresh JSON: {}", e))?;
                    let at = parsed
                        .get("access_token")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| "OAuth response missing access_token".to_string())?
                        .to_string();
                    let rt = parsed
                        .get("refresh_token")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    let idt = parsed
                        .get("id_token")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    logx::info("ACCT", &format!("OAuth token refreshed via {}", label));
                    return Ok((at, rt, idt));
                }
                let code = status.as_u16();
                let detail = signaling::extract_error_message(&txt);
                if matches!(code, 400 | 401 | 403) {
                    return Err(format!(
                        "OAuth refresh rejected (HTTP {}): {}",
                        code, detail
                    ));
                }
                last_err = format!("OAuth refresh HTTP {}: {}", code, detail);
            }
            Err(e) => {
                last_err = format!("OAuth refresh network error ({}): {}", label, e);
            }
        }
    }

    Err(last_err)
}

#[derive(Debug)]
pub struct UsageCheckResult {
    pub quota: AccountQuota,
    pub plan_type: Option<String>,
    pub email: Option<String>,
    pub account_id: Option<String>,
}

/// Checks live ChatGPT/Codex subscription quota via `GET https://chatgpt.com/backend-api/wham/usage`.
pub async fn check_wham_usage(
    auth: &CodexAuth,
    proxy_override: Option<&str>,
) -> Result<UsageCheckResult, (u16, String)> {
    let routes = signaling::build_route_plan(proxy_override);
    let mut last_err = (0u16, String::new());

    for (label, px_url, conn_s, tot_s, h1_only) in routes {
        let client = match signaling::build_http_client(px_url.as_deref(), conn_s, tot_s, h1_only) {
            Ok(c) => c,
            Err(e) => {
                last_err = (0, e);
                continue;
            }
        };

        let mut req = client
            .get(WHAM_USAGE_URL)
            .header("Authorization", format!("Bearer {}", auth.access_token))
            .header("Accept", "application/json")
            .header("User-Agent", "OpenDive/0.1 (Windows)");
        if let Some(ref acct) = auth.account_id {
            req = req.header("ChatGPT-Account-ID", acct);
        }

        match req.send().await {
            Ok(resp) => {
                let status = resp.status();
                let code = status.as_u16();
                let txt = resp.text().await.unwrap_or_default();
                if status.is_success() {
                    let v: Value = serde_json::from_str(&txt)
                        .map_err(|e| (code, format!("Invalid usage JSON: {}", e)))?;
                    let rl = v.get("rate_limit");
                    let allowed = rl
                        .and_then(|r| r.get("allowed"))
                        .and_then(|b| b.as_bool())
                        .unwrap_or(true);
                    let limit_reached = rl
                        .and_then(|r| r.get("limit_reached"))
                        .and_then(|b| b.as_bool())
                        .unwrap_or(false);
                    let primary = rl.and_then(|r| r.get("primary_window"));
                    let secondary = rl.and_then(|r| r.get("secondary_window"));

                    let quota = AccountQuota {
                        allowed,
                        limit_reached,
                        primary_used_percent: primary
                            .and_then(|w| w.get("used_percent"))
                            .and_then(|n| n.as_f64()),
                        primary_reset_after_secs: primary
                            .and_then(|w| w.get("reset_after_seconds"))
                            .and_then(|n| n.as_u64()),
                        secondary_used_percent: secondary
                            .and_then(|w| w.get("used_percent"))
                            .and_then(|n| n.as_f64()),
                        secondary_reset_after_secs: secondary
                            .and_then(|w| w.get("reset_after_seconds"))
                            .and_then(|n| n.as_u64()),
                        checked_at_unix: now_unix_secs(),
                    };

                    return Ok(UsageCheckResult {
                        quota,
                        plan_type: v
                            .get("plan_type")
                            .and_then(|s| s.as_str())
                            .map(|s| s.to_string()),
                        email: v
                            .get("email")
                            .and_then(|s| s.as_str())
                            .map(|s| s.to_string()),
                        account_id: v
                            .get("account_id")
                            .and_then(|s| s.as_str())
                            .map(|s| s.to_string()),
                    });
                }
                let detail = signaling::extract_error_message(&txt);
                if matches!(code, 400 | 401 | 403 | 404 | 429) {
                    return Err((code, format!("HTTP {}: {}", code, detail)));
                }
                last_err = (code, format!("HTTP {}: {}", code, detail));
            }
            Err(e) => {
                last_err = (0, format!("Network error ({}): {}", label, e));
            }
        }
    }

    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cpa_flat_and_codex_nested_and_array() {
        let fake_jwt = "hdr.eyJleHAiOjQwMDAwMDAwMDAsImh0dHBzOi8vYXBpLm9wZW5haS5jb20vYXV0aCI6eyJjaGF0Z3B0X3BsYW5fdHlwZSI6InBsdXMiLCJjaGF0Z3B0X2FjY291bnRfaWQiOiJhY2N0LTEyMyJ9LCJodHRwczovL2FwaS5vcGVuYWkuY29tL3Byb2ZpbGUiOnsiZW1haWwiOiJ0ZXN0QGV4YW1wbGUuY29tIn19.sig";

        // 1. CPA flat codex-*.json
        let cpa_flat = json!({
            "type": "codex",
            "email": "flat@example.com",
            "account_id": "acct-flat-1",
            "plan_type": "pro",
            "access_token": fake_jwt,
            "refresh_token": "rt_dummy_1"
        })
        .to_string();
        let (list1, warn1, skip1) = parse_cpa_or_codex_text(&cpa_flat, "cpa");
        assert_eq!(list1.len(), 1);
        assert_eq!(skip1, 0);
        assert!(warn1.is_empty());
        assert_eq!(list1[0].email.as_deref(), Some("flat@example.com"));
        assert_eq!(list1[0].plan_type.as_deref(), Some("pro"));
        assert_eq!(list1[0].refresh_token.as_deref(), Some("rt_dummy_1"));

        // 2. Official Codex CLI nested auth.json
        let codex_nested = json!({
            "auth_mode": "chatgpt",
            "tokens": {
                "access_token": fake_jwt,
                "refresh_token": "rt_dummy_2",
                "account_id": "acct-nested-2"
            }
        })
        .to_string();
        let (list2, _, _) = parse_cpa_or_codex_text(&codex_nested, "codex");
        assert_eq!(list2.len(), 1);
        assert_eq!(list2[0].account_id.as_deref(), Some("acct-nested-2"));
        assert_eq!(list2[0].email.as_deref(), Some("test@example.com"));
        assert_eq!(list2[0].plan_type.as_deref(), Some("plus"));

        // 3. Array mixing Codex + non-Codex CPA file (claude should be skipped)
        let mixed = json!([
            { "type": "claude", "access_token": "sk-ant-123" },
            { "type": "codex", "access_token": fake_jwt, "account_id": "acct-3" }
        ])
        .to_string();
        let (list3, warn3, skip3) = parse_cpa_or_codex_text(&mixed, "batch");
        assert_eq!(list3.len(), 1);
        assert_eq!(skip3, 1);
        assert_eq!(warn3.len(), 1);
    }

    #[test]
    fn test_mask_token_never_leaks_full_value() {
        let masked = mask_token("eyJhbGciOiJSUzI1NiJ9.payload.signature1234");
        assert!(masked.starts_with("eyJhbG"));
        assert!(masked.ends_with("1234"));
        assert!(masked.contains('…'));
        assert!(!masked.contains("payload"));
    }

    #[test]
    fn test_app_settings_defaults_official_skydive_memory_sharing_on() {
        assert!(AppSettings::default().task_memory_enabled);
        assert!(AppSettings::default().share_official_skydive_db);

        let from_empty: AppSettings = serde_json::from_str("{}").unwrap();
        assert!(from_empty.task_memory_enabled);
        assert!(from_empty.share_official_skydive_db);

        let explicit_off: AppSettings =
            serde_json::from_str(r#"{"share_official_skydive_db": false}"#).unwrap();
        assert!(!explicit_off.share_official_skydive_db);
    }

    #[test]
    fn test_load_from_dir_strips_utf8_bom_on_settings_and_accounts() {
        let dir = std::env::temp_dir().join(format!(
            "opendive_bom_test_{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("settings.json"),
            "\u{feff}{\"reasoning\":\"high\",\"share_official_skydive_db\":false,\"fps\":12}",
        )
        .unwrap();
        fs::write(
            dir.join("accounts.json"),
            "\u{feff}{\"accounts\":[],\"rr_cursor\":3}",
        )
        .unwrap();

        let store = AccountStore::load_from_dir(dir.clone());
        let s = store.settings();
        assert_eq!(s.reasoning, "high");
        assert!(!s.share_official_skydive_db);
        assert_eq!(s.fps, 12);
        assert_eq!(store.rr_cursor, 3);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_switch_active_enables_clears_cooldown_and_persists() {
        let dir = std::env::temp_dir().join(format!(
            "opendive_acct_switch_test_{}",
            Uuid::new_v4().simple()
        ));
        let mut store = AccountStore::load_from_dir(dir.clone());
        let jwt_a = "h.eyJleHAiOjQwMDAwMDAwMDAsImh0dHBzOi8vYXBpLm9wZW5haS5jb20vYXV0aCI6eyJjaGF0Z3B0X3BsYW5fdHlwZSI6InBsdXMiLCJjaGF0Z3B0X2FjY291bnRfaWQiOiJhY2N0LWEifSwiZW1haWwiOiJhQGV4YW1wbGUuY29tIn0.s";
        let jwt_b = "h.eyJleHAiOjQwMDAwMDAwMDAsImh0dHBzOi8vYXBpLm9wZW5haS5jb20vYXV0aCI6eyJjaGF0Z3B0X3BsYW5fdHlwZSI6InRlYW0iLCJjaGF0Z3B0X2FjY291bnRfaWQiOiJhY2N0LWIifSwiZW1haWwiOiJiQGV4YW1wbGUuY29tIn0.s";
        let raw = format!(
            r#"[{{"access_token":"{}","account_id":"acct-a","email":"a@example.com"}},{{"access_token":"{}","account_id":"acct-b","email":"b@example.com"}}]"#,
            jwt_a, jwt_b
        );
        let imp = store.import_raw_text(&raw, "test");
        assert_eq!(imp.imported, 2);
        let list = store.list_public();
        assert_eq!(list.len(), 2);
        assert_ne!(list[0].memory_key, list[1].memory_key);

        let id_b = list[1].id.clone();
        store.mark_rate_limited(&id_b, "429");
        store.set_enabled(&id_b, false).unwrap();

        let switched = store.switch_active(&id_b).unwrap();
        assert_eq!(switched.id, id_b);
        assert!(switched.enabled);
        assert!(switched.cooldown_until_unix.is_none());
        assert_eq!(store.effective_active_id().as_deref(), Some(id_b.as_str()));
        assert!(store.settings().inherit_memory_on_switch);

        let reloaded = AccountStore::load_from_dir(dir.clone());
        assert_eq!(
            reloaded.effective_active_id().as_deref(),
            Some(id_b.as_str())
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_same_email_workspaces_get_disambiguated_labels() {
        let dir = std::env::temp_dir().join(format!(
            "opendive_ws_label_test_{}",
            Uuid::new_v4().simple()
        ));
        let mut store = AccountStore::load_from_dir(dir.clone());
        let jwt_1 = "h.eyJleHAiOjQwMDAwMDAwMDAsImh0dHBzOi8vYXBpLm9wZW5haS5jb20vYXV0aCI6eyJjaGF0Z3B0X3BsYW5fdHlwZSI6InRlYW0iLCJjaGF0Z3B0X2FjY291bnRfaWQiOiIwYjljNTE0Ni0xMTExIn0sImVtYWlsIjoic2FtZUBleGFtcGxlLmNvbSJ9.s";
        let jwt_2 = "h.eyJleHAiOjQwMDAwMDAwMDAsImh0dHBzOi8vYXBpLm9wZW5haS5jb20vYXV0aCI6eyJjaGF0Z3B0X3BsYW5fdHlwZSI6InRlYW0iLCJjaGF0Z3B0X2FjY291bnRfaWQiOiJhYjQ3NjEwOC0yMjIyIn0sImVtYWlsIjoic2FtZUBleGFtcGxlLmNvbSJ9.s";
        let raw = format!(
            r#"[{{"access_token":"{}","account_id":"0b9c5146-1111","email":"same@example.com"}},{{"access_token":"{}","account_id":"ab476108-2222","email":"same@example.com"}}]"#,
            jwt_1, jwt_2
        );
        store.import_raw_text(&raw, "test");
        let first_key = store.list_public()[0].memory_key.clone();
        store.ensure_official_skydive_account_key(&first_key);

        let list = store.list_public();
        assert_eq!(list.len(), 2);
        assert!(list[0].label.contains("[0b9c5146·主库]"));
        assert!(list[1].label.contains("[ab476108]"));
        assert!(!list[1].label.contains("主库"));
        let _ = fs::remove_dir_all(&dir);
    }
}
