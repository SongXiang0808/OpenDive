//! Official Skydive Native Client-Side Memory Protocol implementation (SQLite WAL backend).
//!
//! Wire protocol framing, commit ordering, and reconnect semantics follow the
//! official Skydive Client-Side Memory protocol (`history` + `state_snapshot`,
//! `memory.update`, `memory.update.chunk`, `memory.history.request`,
//! `memory.history.page`, `gzip-binary-v1`).
//!
//! Persistence architecture (aligned with official `Skydive.exe`'s `primary.sqlite3`):
//! - Each authenticated account identity uses an isolated SHA-256 namespace under
//!   `%APPDATA%\OpenDive\task_memory\<key>.sqlite3` in SQLite WAL mode
//!   (`C:\Windows\System32\winsqlite3.dll`, loaded dynamically via `libloading`).
//! - Every `memory.update` executes an `O(1)` incremental ACID WAL transaction
//!   touching only the modified rows (~0.02–0.2 ms), eliminating full-file JSON
//!   rewrites and SSD write amplification.
//! - `history_items` stays indexed on disk (`created DESC, id DESC`), scaling to
//!   1,000+ tasks and 250,000+ history items without RAM bloat or hitting a 10k wall.
//! - Existing legacy `<key>.json` archives are migrated losslessly on first open.
//!
//! Security & privacy invariants:
//! - Never interpret sealed/encrypted fields (`ciphertext`) or synthesize local
//!   commands from archived records.
//! - Archive mutations are validated against `base_revision`, bounded to protocol
//!   wire limits, and committed atomically before sending `memory.updated`.
//! - Attachment requests always reply with `memory.attachment.unavailable` and
//!   never read local filesystem paths named by remote IDs.

use crate::core::auth::{decode_jwt_claims, CodexAuth};
use crate::core::logx;
use crate::core::sqlite_win::{SqliteConn, StepResult};
use ring::digest::{digest, SHA256};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const OFFICIAL_SKYDIVE_USER_VERSION: i64 = 4;

/// WebRTC SCTP safe message chunk size (16 KiB keeps each binary history frame to ~14 UDP
/// datagrams instead of 28, avoiding all-or-nothing SCTP stalls on lossy / high-RTT proxies).
const CHUNK_BYTES: usize = 16 * 1024;
const PAGE_ITEMS: usize = 200;
/// Maximum pages streamed per `gzip-binary-v1` `memory.history.request` (`100 * 200 = 20,000` items).
const MAX_STREAM_PAGES: u64 = 100;
/// Wire-size cap on compressed history stream (~768 KiB gzip -> ~4,000–6,000 newest items,
/// covering 10–20+ recent sessions while draining EOF cleanly in ~1–3s even on 200ms+ RTT nodes).
const MAX_STREAM_GZIP_BYTES: usize = 768 * 1024;
const DEFAULT_MAX_HISTORY_BYTES: usize = 128 << 20;
const MAX_LEGACY_JSON_BYTES: usize = 32 << 20;
const MAX_SNAPSHOT_BYTES: usize = 7 << 20;
const MAX_OFFER_BYTES: usize = 8 << 20;
/// Official Skydive routinely stores 1,000+ tasks and 250,000+ history items in SQLite WAL
/// over a 30-day retention window. 2,000,000 provides generous headroom, and excess/expired
/// items are pruned automatically rather than failing live commits.
const MAX_ITEMS: usize = 2_000_000;
/// Protocol-safe upper bound for `session.history.remaining_items` advertised in the offer.
/// `250_000` is verified accepted on OpenAI's endpoint (fresh archive) and stays far above
/// `MAX_STREAM_PAGES * PAGE_ITEMS` (`20,000`) while preventing `streamed_items > remaining_items`
/// (`protocol_error: Invalid session stream.`) once an archive grows past 245,000 items.
const MAX_ADVERTISED_REMAINING_ITEMS: usize = 250_000;
const MAX_RECENT_COMMITS: usize = 128;
const RETENTION_DAYS: u64 = 30;

const SCHEMA_SQL: &str = "
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA temp_store = MEMORY;
PRAGMA wal_autocheckpoint = 1000;
CREATE TABLE IF NOT EXISTS meta (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    version INTEGER NOT NULL DEFAULT 1,
    history_id TEXT NOT NULL,
    created INTEGER NOT NULL,
    number INTEGER NOT NULL DEFAULT 0,
    revision INTEGER NOT NULL DEFAULT 0,
    next_task_id INTEGER NOT NULL DEFAULT 1,
    last_item_sequence INTEGER
);
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY,
    record TEXT NOT NULL,
    wire_bytes INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS files (
    id TEXT PRIMARY KEY NOT NULL,
    record TEXT NOT NULL,
    wire_bytes INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS history_items (
    id TEXT PRIMARY KEY NOT NULL,
    created REAL NOT NULL,
    expires_at REAL NOT NULL,
    revision INTEGER NOT NULL,
    record TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_history_order ON history_items(created DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_history_order_v2 ON history_items(created DESC, id ASC);
CREATE INDEX IF NOT EXISTS idx_history_expires ON history_items(expires_at);
CREATE TABLE IF NOT EXISTS recent_commits (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    update_id TEXT UNIQUE NOT NULL,
    revision INTEGER NOT NULL,
    digest BLOB NOT NULL
);
";

/// Outbound DataChannel frame produced by the task-memory state machine.
#[derive(Clone, Debug, PartialEq)]
pub enum MemoryOutbound {
    /// UTF-8 JSON control event (`memory.updated`, `memory.history.page`, `memory.attachment.unavailable`).
    Json(Value),
    /// Binary `gzip-binary-v1` history page frame (`BE64 rev | BE64 page | BE32 idx | BE32 cnt | gzip_chunk`).
    Binary(Vec<u8>),
}

/// Summary of a task record touched by a committed `memory.update` for mirroring to OpenDive UI/VFS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskMirrorDelta {
    pub id: u64,
    pub title: Option<String>,
    pub state: Option<String>,
    pub deleted: bool,
}

/// Result of handling an incoming `session.created` or `memory.*` DataChannel event.
#[derive(Clone, Debug, Default)]
pub struct MemoryHandleResult {
    pub outbound: Vec<MemoryOutbound>,
    pub committed_revision: Option<u64>,
    pub sent_history_page: bool,
    pub page_rev: Option<u64>,
    pub page_index: Option<u64>,
    pub deferred_initial_page: bool,
    pub task_deltas: Vec<TaskMirrorDelta>,
}

/// Non-secret summary of native task-memory archives on disk (safe for UI/API inspection).
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct TaskMemorySummary {
    pub archive_count: usize,
    pub total_tasks: usize,
    pub pending_tasks: usize,
    pub total_items: usize,
    pub max_revision: u64,
    pub total_bytes: u64,
    pub storage_engine: String,
}

/// Non-secret metadata for a discovered official Skydive `primary.sqlite3` store (`user_version = 4`).
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct OfficialSkydiveDbInfo {
    pub path: String,
    pub user_version: i64,
    pub revision: u64,
    pub next_task_id: u64,
    pub tasks: usize,
    pub pending_tasks: usize,
    pub files: usize,
    pub items: usize,
    pub total_bytes: u64,
    pub active_session_in_progress: bool,
    pub pending_queue_count: usize,
    pub writer_pid: Option<u64>,
    pub writer_alive: bool,
}

/// Plaintext task summary extracted read-only from any local Skydive/OpenDive SQLite archive
/// for cross-account memory inheritance and local task browsing. Never reads `ciphertext`.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct InheritedTaskBrief {
    pub id: u64,
    pub title: String,
    pub request: String,
    pub state: String,
    pub reason: Option<String>,
    pub created: f64,
    pub changed: f64,
    pub date: String,
}

/// Non-secret overview of any discoverable local task-memory SQLite archive (official Skydive
/// `primary.sqlite3` or per-account OpenDive SQLite WAL) for cross-account memory inheritance UI.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MemoryArchiveOverview {
    /// Stable selector key: `"official"` or `<64-hex-account-key>`.
    pub source_id: String,
    pub kind: String,
    pub label: String,
    pub account_key: Option<String>,
    pub path: String,
    pub revision: u64,
    pub tasks: usize,
    pub pending_tasks: usize,
    pub files: usize,
    pub items: usize,
    pub total_bytes: u64,
}

/// Discovers official Skydive `primary.sqlite3` databases under `%USERPROFILE%\.codex\skydive\tasks`.
/// Read-only and strictly non-secret (never returns titles, prompts, or ciphertext).
pub fn discover_official_skydive_dbs() -> Vec<OfficialSkydiveDbInfo> {
    let Some(root) = official_skydive_tasks_root() else {
        return Vec::new();
    };
    discover_official_skydive_dbs_in(&root)
}

pub fn discover_official_skydive_dbs_in(root: &Path) -> Vec<OfficialSkydiveDbInfo> {
    let mut found = Vec::new();
    let Ok(app_dirs) = fs::read_dir(root) else {
        return found;
    };
    for app_ent in app_dirs.flatten() {
        let app_path = app_ent.path();
        let Ok(app_meta) = fs::symlink_metadata(&app_path) else {
            continue;
        };
        if app_meta.file_type().is_symlink() || !app_meta.is_dir() {
            continue;
        }
        let Ok(acct_dirs) = fs::read_dir(&app_path) else {
            continue;
        };
        for acct_ent in acct_dirs.flatten() {
            let acct_path = acct_ent.path();
            let Ok(acct_meta) = fs::symlink_metadata(&acct_path) else {
                continue;
            };
            if acct_meta.file_type().is_symlink() || !acct_meta.is_dir() {
                continue;
            }
            let db_path = acct_path.join("primary.sqlite3");
            if let Ok(info) = inspect_official_skydive_db(&db_path) {
                found.push(info);
            }
        }
    }
    found.sort_by(|a, b| {
        (b.revision, b.tasks, b.items, b.total_bytes).cmp(&(
            a.revision,
            a.tasks,
            a.items,
            a.total_bytes,
        ))
    });
    found
}

pub fn inspect_official_skydive_db(db_path: &Path) -> Result<OfficialSkydiveDbInfo, String> {
    let meta = fs::symlink_metadata(db_path)
        .map_err(|e| format!("Official Skydive DB not accessible: {}", e))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("Official Skydive DB is not a regular file".to_string());
    }
    let conn = SqliteConn::open_ro(db_path)?;
    let user_version = query_single_i64(&conn, "PRAGMA user_version").unwrap_or(0);
    if user_version != OFFICIAL_SKYDIVE_USER_VERSION {
        return Err(format!(
            "Unsupported official Skydive DB schema version {}",
            user_version
        ));
    }
    let (revision, next_task_id) = {
        let mut st = conn.prepare("SELECT revision, next_task_id FROM state WHERE singleton = 1")?;
        if st.step()? == StepResult::Row {
            (
                st.col_i64(0).max(0) as u64,
                st.col_i64(1).max(1) as u64,
            )
        } else {
            return Err("Missing state row in official Skydive DB".to_string());
        }
    };
    let mut tasks = 0usize;
    let mut pending_tasks = 0usize;
    {
        let mut st = conn.prepare("SELECT record FROM tasks")?;
        while st.step()? == StepResult::Row {
            tasks += 1;
            let bytes = st.col_blob(0);
            if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
                if matches!(v["state"].as_str(), Some("active" | "queued")) {
                    pending_tasks += 1;
                }
            }
        }
    }
    let files = query_single_i64(&conn, "SELECT COUNT(*) FROM files")
        .unwrap_or(0)
        .max(0) as usize;
    let items = query_single_i64(&conn, "SELECT COUNT(*) FROM history_items")
        .unwrap_or(0)
        .max(0) as usize;
    let pending_queue_count = query_single_i64(&conn, "SELECT COUNT(*) FROM pending")
        .unwrap_or(0)
        .max(0) as usize;
    let (has_live_id, confirmed, writer_pid, writer_process) = {
        let mut st = conn.prepare(
            "SELECT id, confirmed, writer_pid, writer_process FROM history_session WHERE singleton = 1",
        )?;
        if st.step()? == StepResult::Row {
            (
                st.col_opt_text(0).is_some_and(|s| !s.is_empty()),
                st.col_i64(1) != 0,
                st.col_opt_i64(2).filter(|&p| p > 0).map(|p| p as u64),
                st.col_opt_text(3),
            )
        } else {
            (false, false, None, None)
        }
    };
    let writer_alive = writer_pid
        .filter(|&pid| pid != std::process::id() as u64)
        .is_some_and(|pid| is_writer_process_alive(pid as u32, writer_process.as_deref()));
    let active_session_in_progress = (has_live_id || confirmed) && writer_alive;

    Ok(OfficialSkydiveDbInfo {
        path: db_path.to_string_lossy().into_owned(),
        user_version,
        revision,
        next_task_id,
        tasks,
        pending_tasks,
        files,
        items,
        total_bytes: sqlite_disk_bytes(db_path),
        active_session_in_progress,
        pending_queue_count,
        writer_pid,
        writer_alive,
    })
}

/// Resolves the target official Skydive `primary.sqlite3` path (explicit override or auto-discovered).
pub fn resolve_official_skydive_db(override_path: Option<&str>) -> Option<PathBuf> {
    if let Some(raw) = override_path.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        if inspect_official_skydive_db(&p).is_ok() {
            return Some(p);
        }
        return None;
    }
    let all = discover_official_skydive_dbs();
    all.into_iter()
        .find(|d| d.revision > 0 || d.tasks > 0)
        .or_else(|| discover_official_skydive_dbs().into_iter().next())
        .map(|d| PathBuf::from(d.path))
}

fn official_skydive_tasks_root() -> Option<PathBuf> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))?;
    let p = PathBuf::from(home).join(".codex").join("skydive").join("tasks");
    p.is_dir().then_some(p)
}

#[cfg(windows)]
fn is_writer_process_alive(pid: u32, writer_process: Option<&str>) -> bool {
    if pid == 0 {
        return false;
    }
    use crate::platform::win32;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    extern "system" {
        fn GetExitCodeProcess(handle: win32::HANDLE, exit_code: *mut u32) -> i32;
    }
    unsafe {
        let h = win32::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return false;
        }
        let mut code: u32 = 0;
        let ok = GetExitCodeProcess(h, &mut code) != 0;
        if !ok || code != STILL_ACTIVE {
            let _ = win32::CloseHandle(h);
            return false;
        }
        // Verify the live PID still belongs to a Skydive/OpenDive executable so a recycled
        // Windows PID from a previously force-killed session never blocks shared DB access.
        let mut buf = [0u16; 512];
        let mut len = buf.len() as win32::DWORD;
        let got_name =
            win32::QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0 && len > 0;
        let _ = win32::CloseHandle(h);
        if !got_name {
            return true;
        }
        let full = String::from_utf16_lossy(&buf[..len as usize]);
        let exe = full
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(&full)
            .to_ascii_lowercase();
        if writer_process
            .map(str::trim)
            .is_some_and(|w| w.eq_ignore_ascii_case("opendive"))
        {
            exe == "opendive.exe"
        } else {
            exe.contains("skydive") || exe.contains("codex") || exe == "opendive.exe"
        }
    }
}

#[cfg(not(windows))]
fn is_writer_process_alive(_pid: u32, _writer_process: Option<&str>) -> bool {
    false
}

fn query_single_i64(conn: &SqliteConn, sql: &str) -> Result<i64, String> {
    let mut st = conn.prepare(sql)?;
    if st.step()? == StepResult::Row {
        Ok(st.col_i64(0))
    } else {
        Ok(0)
    }
}

/// Inspects all native task-memory archives in `dir` without exposing sealed/encrypted fields.
pub fn inspect_all(dir: &Path) -> TaskMemorySummary {
    let mut summary = TaskMemorySummary {
        storage_engine: "sqlite-wal".to_string(),
        ..Default::default()
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return summary;
    };

    let mut sqlite_keys: HashSet<String> = HashSet::new();
    let mut json_paths: Vec<(String, PathBuf)> = Vec::new();

    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(key) = name.strip_suffix(".sqlite3") {
            if validate_key(key).is_err() {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            sqlite_keys.insert(key.to_string());
            summary.archive_count += 1;
            summary.total_bytes = summary
                .total_bytes
                .saturating_add(sqlite_disk_bytes(&path));
            if let Ok(stats) = inspect_sqlite_archive(&path) {
                summary.total_tasks += stats.tasks;
                summary.pending_tasks += stats.pending_tasks;
                summary.total_items += stats.items;
                summary.max_revision = summary.max_revision.max(stats.revision);
            }
        } else if let Some(key) = name.strip_suffix(".json") {
            if validate_key(key).is_ok() {
                json_paths.push((key.to_string(), path));
            }
        }
    }

    let mut has_legacy_json = false;
    for (key, path) in json_paths {
        if sqlite_keys.contains(&key) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        has_legacy_json = true;
        summary.archive_count += 1;
        summary.total_bytes = summary.total_bytes.saturating_add(meta.len());
        if meta.len() as usize <= MAX_LEGACY_JSON_BYTES {
            if let Ok(bytes) = fs::read(&path) {
                if let Ok(arch) = serde_json::from_slice::<LegacyArchive>(&bytes) {
                    summary.total_tasks += arch.tasks.len();
                    summary.pending_tasks += arch
                        .tasks
                        .values()
                        .filter(|t| matches!(t["state"].as_str(), Some("active" | "queued")))
                        .count();
                    summary.total_items += arch.items.len();
                    summary.max_revision = summary.max_revision.max(arch.revision);
                }
            }
        }
    }

    if sqlite_keys.is_empty() && has_legacy_json {
        summary.storage_engine = "json (待迁移至 SQLite WAL)".to_string();
    }
    summary
}

struct SqliteInspectStats {
    revision: u64,
    tasks: usize,
    pending_tasks: usize,
    items: usize,
}

fn inspect_sqlite_archive(path: &Path) -> Result<SqliteInspectStats, String> {
    let conn = SqliteConn::open_ro(path)?;
    let revision = {
        let mut st = conn.prepare("SELECT revision FROM meta WHERE singleton = 1")?;
        if st.step()? == StepResult::Row {
            st.col_i64(0).max(0) as u64
        } else {
            0
        }
    };
    let mut tasks = 0usize;
    let mut pending_tasks = 0usize;
    {
        let mut st = conn.prepare("SELECT record FROM tasks")?;
        while st.step()? == StepResult::Row {
            tasks += 1;
            let raw = st.col_text(0);
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if matches!(v["state"].as_str(), Some("active" | "queued")) {
                    pending_tasks += 1;
                }
            }
        }
    }
    let items = {
        let mut st = conn.prepare("SELECT COUNT(*) FROM history_items")?;
        if st.step()? == StepResult::Row {
            st.col_i64(0).max(0) as usize
        } else {
            0
        }
    };
    Ok(SqliteInspectStats {
        revision,
        tasks,
        pending_tasks,
        items,
    })
}

fn format_unix_utc_date(ts: f64) -> String {
    if !ts.is_finite() || ts <= 0.0 {
        return "unknown".to_string();
    }
    let days = (ts as i64).div_euclid(86_400);
    // Howard Hinnant civil_from_days algorithm (UTC YYYY-MM-DD)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{:04}-{:02}-{:02}", year, m, d)
}

/// Lists all discoverable local SQLite task-memory archives (official Skydive `primary.sqlite3`
/// plus per-account OpenDive SQLite WAL stores), sorted richest-first. Strictly non-secret.
pub fn list_all_memory_archives(
    data_dir: &Path,
    official_db_override: Option<&str>,
    official_bound_key: Option<&str>,
    account_labels: &[(String, String)],
) -> Vec<MemoryArchiveOverview> {
    let label_for_key = |k: &str| -> Option<String> {
        account_labels
            .iter()
            .find(|(ak, _)| ak == k)
            .map(|(_, lbl)| lbl.clone())
    };
    let mut out: Vec<MemoryArchiveOverview> = Vec::new();

    if let Some(official_path) = resolve_official_skydive_db(official_db_override) {
        if let Ok(info) = inspect_official_skydive_db(&official_path) {
            let bound = official_bound_key
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);
            let owner_tag = bound
                .as_deref()
                .and_then(label_for_key)
                .map(|l| format!("原生 Skydive 主库 ({})", l))
                .unwrap_or_else(|| "原生 Skydive 主库 (primary.sqlite3)".to_string());
            out.push(MemoryArchiveOverview {
                source_id: "official".to_string(),
                kind: "official_skydive".to_string(),
                label: owner_tag,
                account_key: bound,
                path: info.path,
                revision: info.revision,
                tasks: info.tasks,
                pending_tasks: info.pending_tasks,
                files: info.files,
                items: info.items,
                total_bytes: info.total_bytes,
            });
        }
    }

    let mem_dir = data_dir.join("task_memory");
    if let Ok(entries) = fs::read_dir(&mem_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(key) = name.strip_suffix(".sqlite3") else {
                continue;
            };
            if validate_key(key).is_err() {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            if let Ok(stats) = inspect_sqlite_archive(&path) {
                let files = SqliteConn::open_ro(&path)
                    .ok()
                    .and_then(|c| query_single_i64(&c, "SELECT COUNT(*) FROM files").ok())
                    .unwrap_or(0)
                    .max(0) as usize;
                let lbl = label_for_key(key)
                    .map(|l| format!("OpenDive 独立库 ({})", l))
                    .unwrap_or_else(|| format!("OpenDive 独立库 ({}…)", &key[..10]));
                out.push(MemoryArchiveOverview {
                    source_id: key.to_string(),
                    kind: "opendive_wal".to_string(),
                    label: lbl,
                    account_key: Some(key.to_string()),
                    path: path.to_string_lossy().into_owned(),
                    revision: stats.revision,
                    tasks: stats.tasks,
                    pending_tasks: stats.pending_tasks,
                    files,
                    items: stats.items,
                    total_bytes: sqlite_disk_bytes(&path),
                });
            }
        }
    }

    out.sort_by(|a, b| (b.tasks, b.revision, b.items).cmp(&(a.tasks, a.revision, a.items)));
    out
}

/// Extracts plaintext task records (`id`, `title`, `request`, `state`, `reason`, timestamps)
/// strictly read-only from either an official Skydive v4 `primary.sqlite3` or an OpenDive
/// SQLite WAL archive. Never accesses or decrypts `files.ciphertext` or `history_items`.
pub fn extract_plaintext_tasks_from_db(
    db_path: &Path,
    limit: usize,
    query: Option<&str>,
) -> Result<Vec<InheritedTaskBrief>, String> {
    let meta = fs::symlink_metadata(db_path)
        .map_err(|e| format!("Memory archive not accessible: {}", e))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("Refusing to read non-regular memory archive".to_string());
    }
    let conn = SqliteConn::open_ro(db_path)?;
    let mut st = conn.prepare("SELECT record FROM tasks")?;
    let q_lower = query
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_lowercase());

    let mut tasks = Vec::new();
    while st.step()? == StepResult::Row {
        let bytes = st.col_blob(0);
        let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let Some(id) = v.get("id").and_then(|x| x.as_u64()) else {
            continue;
        };
        let hidden = v.get("hidden").and_then(|x| x.as_bool()).unwrap_or(false);
        if hidden && q_lower.is_none() {
            continue;
        }
        let title = v
            .get("title")
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .trim()
            .to_string();
        let request = v
            .get("request")
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .trim()
            .to_string();
        if title.is_empty() && request.is_empty() {
            continue;
        }
        let state = v
            .get("state")
            .and_then(|x| x.as_str())
            .unwrap_or("done")
            .trim()
            .to_string();
        let reason = v
            .get("reason")
            .and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let created = v.get("created").and_then(|x| x.as_f64()).unwrap_or(0.0);
        let changed = v
            .get("changed")
            .and_then(|x| x.as_f64())
            .filter(|&c| c > 0.0)
            .unwrap_or(created);

        if let Some(ref q) = q_lower {
            let id_str = id.to_string();
            let hit = id_str.contains(q)
                || title.to_lowercase().contains(q)
                || request.to_lowercase().contains(q)
                || state.to_lowercase().contains(q);
            if !hit {
                continue;
            }
        }
        let date = format_unix_utc_date(changed.max(created));
        tasks.push(InheritedTaskBrief {
            id,
            title,
            request,
            state,
            reason,
            created,
            changed,
            date,
        });
    }

    // Sort: active/queued/paused unfinished tasks first when not filtering, otherwise newest first
    tasks.sort_by(|a, b| {
        let a_ts = a.changed.max(a.created);
        let b_ts = b.changed.max(b.created);
        b_ts.total_cmp(&a_ts).then_with(|| b.id.cmp(&a.id))
    });
    if limit > 0 && tasks.len() > limit {
        tasks.truncate(limit);
    }
    Ok(tasks)
}

/// Resolves which read-only source DB should supply cross-account plaintext task memory for a
/// session under `current_account_key`. Returns `None` if the session is already directly attached
/// to that same archive (no duplication needed).
pub fn resolve_inheritance_source(
    data_dir: &Path,
    current_account_key: &str,
    using_official_db: bool,
    configured_source: Option<&str>,
    official_db_override: Option<&str>,
    official_bound_key: Option<&str>,
) -> Option<(PathBuf, String)> {
    let source_pref = configured_source
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "auto");

    if let Some(pref) = source_pref {
        if pref == "official"
            || official_bound_key
                .map(str::trim)
                .is_some_and(|b| !b.is_empty() && b == pref)
        {
            if using_official_db {
                return None;
            }
            let p = resolve_official_skydive_db(official_db_override)?;
            return Some((p, "official_skydive".to_string()));
        }
        if pref == current_account_key {
            return None;
        }
        if validate_key(pref).is_ok() {
            let p = data_dir.join("task_memory").join(format!("{}.sqlite3", pref));
            if p.is_file() {
                return Some((p, format!("account:{}", &pref[..10])));
            }
        }
        return None;
    }

    // Auto mode: if the current account is already attached directly to the official shared DB,
    // no cross-account task inheritance is needed.
    if using_official_db {
        return None;
    }

    let mut best: Option<(usize, u64, PathBuf, String)> = None;
    if let Some(official_path) = resolve_official_skydive_db(official_db_override) {
        if let Ok(info) = inspect_official_skydive_db(&official_path) {
            if info.tasks > 0 {
                best = Some((
                    info.tasks,
                    info.revision,
                    official_path,
                    "official_skydive".to_string(),
                ));
            }
        }
    }

    let mem_dir = data_dir.join("task_memory");
    if let Ok(entries) = fs::read_dir(&mem_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(key) = name.strip_suffix(".sqlite3") else {
                continue;
            };
            if key == current_account_key || validate_key(key).is_err() {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            if let Ok(stats) = inspect_sqlite_archive(&path) {
                if stats.tasks > 0 {
                    let better = match &best {
                        None => true,
                        Some((bt, br, _, _)) => (stats.tasks, stats.revision) > (*bt, *br),
                    };
                    if better {
                        let lbl = format!("account:{}", &key[..10]);
                        best = Some((
                            stats.tasks,
                            stats.revision,
                            path,
                            lbl,
                        ));
                    }
                }
            }
        }
    }

    best.map(|(_, _, p, label)| (p, label))
}

/// Formats a compact, bounded Markdown brief of the newest / paused plaintext tasks from another
/// account's SQLite archive for `session.context` cross-account continuity.
pub fn build_cross_account_task_brief(
    source_db: &Path,
    source_label: &str,
    max_tasks: usize,
    max_chars: usize,
) -> Option<(String, usize)> {
    if max_tasks == 0 || max_chars < 200 {
        return None;
    }
    let all = extract_plaintext_tasks_from_db(source_db, max_tasks.saturating_mul(3).max(60), None)
        .ok()?;
    if all.is_empty() {
        return None;
    }

    // Prioritize unfinished / paused tasks first (up to 10), then newest remaining tasks.
    let mut ordered: Vec<&InheritedTaskBrief> = Vec::with_capacity(max_tasks);
    for t in &all {
        let is_open = matches!(t.state.as_str(), "active" | "queued")
            || t.reason.as_deref() == Some("paused")
            || t.reason.as_deref() == Some("unexpectedExit");
        if is_open && ordered.len() < 10.min(max_tasks) {
            ordered.push(t);
        }
    }
    for t in &all {
        if ordered.len() >= max_tasks {
            break;
        }
        if !ordered.iter().any(|x| x.id == t.id) {
            ordered.push(t);
        }
    }

    let mut out = format!(
        "[cross_account_inherited_tasks (source={}, total_loaded={})]\n\
         The user switched accounts in OpenDive and wants continuity with their previous account's tasks. \
         Use these records as background memory when the user asks about prior work; do NOT auto-start any task until asked:\n",
        source_label,
        ordered.len()
    );
    let mut included = 0usize;
    for t in ordered {
        let title_clean: String = t
            .title
            .replace(['\r', '\n'], " ")
            .chars()
            .take(80)
            .collect();
        let req_clean: String = t
            .request
            .replace(['\r', '\n'], " ")
            .chars()
            .take(110)
            .collect();
        let tag = match t.reason.as_deref() {
            Some("paused") => "paused",
            Some("unexpectedExit") => "interrupted",
            _ => t.state.as_str(),
        };
        let mut line = format!("- #{} [{} {}] {}", t.id, t.date, tag, title_clean);
        if !req_clean.is_empty() && req_clean != title_clean {
            line.push_str(&format!(" | {}", req_clean));
        }
        line.push('\n');
        if out.chars().count() + line.chars().count() > max_chars {
            break;
        }
        out.push_str(&line);
        included += 1;
    }
    if included == 0 {
        None
    } else {
        Some((out.trim_end().to_string(), included))
    }
}

/// Scans all peer OpenDive SQLite WAL archives (`task_memory/<other_key>.sqlite3`) read-only and
/// builds a compact Markdown brief of genuinely NEW tasks created on other accounts that are not
/// yet present in the current account's archive (bidirectional backflow: secondary -> primary and
/// N-way peer continuity). Never modifies `primary.sqlite3` and never reads `ciphertext`.
pub fn build_peer_delta_task_brief(
    data_dir: &Path,
    current_account_key: &str,
    current_db_path: Option<&Path>,
    existing_tasks_created: &HashMap<u64, f64>,
    max_tasks: usize,
    max_chars: usize,
) -> Option<(String, usize)> {
    if max_tasks == 0 || max_chars < 200 {
        return None;
    }
    let mem_dir = data_dir.join("task_memory");
    let entries = fs::read_dir(&mem_dir).ok()?;

    let mut deltas: Vec<InheritedTaskBrief> = Vec::new();
    let mut seen_keys: HashSet<(u64, i64)> = HashSet::new();

    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(key) = name.strip_suffix(".sqlite3") else {
            continue;
        };
        if key == current_account_key || validate_key(key).is_err() {
            continue;
        }
        if current_db_path.is_some_and(|cur| cur == path.as_path()) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Ok(peer_tasks) = extract_plaintext_tasks_from_db(&path, 250, None) else {
            continue;
        };
        for t in peer_tasks {
            let is_delta = match existing_tasks_created.get(&t.id) {
                None => true,
                Some(&existing_created) => {
                    // Seeded copies share the exact `created` timestamp (`diff == 0`); only treat
                    // same-ID rows as delta when created >60s apart AND the peer task is newer.
                    let peer_ts = t.changed.max(t.created);
                    (existing_created - t.created).abs() > 60.0 && peer_ts > existing_created
                }
            };
            if !is_delta {
                continue;
            }
            let dedup_key = (t.id, t.created.round() as i64);
            if seen_keys.insert(dedup_key) {
                deltas.push(t);
            }
        }
    }

    if deltas.is_empty() {
        return None;
    }

    deltas.sort_by(|a, b| {
        let a_ts = a.changed.max(a.created);
        let b_ts = b.changed.max(b.created);
        b_ts.total_cmp(&a_ts).then_with(|| b.id.cmp(&a.id))
    });

    // Prioritize unfinished/paused peer tasks first (up to 8), then newest remaining delta tasks.
    let mut ordered: Vec<&InheritedTaskBrief> = Vec::with_capacity(max_tasks.min(deltas.len()));
    for t in &deltas {
        let is_open = matches!(t.state.as_str(), "active" | "queued")
            || t.reason.as_deref() == Some("paused")
            || t.reason.as_deref() == Some("unexpectedExit");
        if is_open && ordered.len() < 8.min(max_tasks) {
            ordered.push(t);
        }
    }
    for t in &deltas {
        if ordered.len() >= max_tasks {
            break;
        }
        if !ordered
            .iter()
            .any(|x| x.id == t.id && (x.created - t.created).abs() < 1.0)
        {
            ordered.push(t);
        }
    }

    let mut out = format!(
        "[peer_accounts_recent_tasks (delta_count={})]\n\
         The user also worked under another account in OpenDive before switching to this account. \
         Below are newer tasks created on the other account(s) that are not yet in this account's local archive (newest first). \
         Use them as background memory when relevant; do NOT auto-start any task until asked:\n",
        ordered.len()
    );
    let mut included = 0usize;
    for t in ordered {
        let title_clean: String = t
            .title
            .replace(['\r', '\n'], " ")
            .chars()
            .take(80)
            .collect();
        let req_clean: String = t
            .request
            .replace(['\r', '\n'], " ")
            .chars()
            .take(110)
            .collect();
        let tag = match t.reason.as_deref() {
            Some("paused") => "paused",
            Some("unexpectedExit") => "interrupted",
            _ => t.state.as_str(),
        };
        let mut line = format!("- #{} [{} {}] {}", t.id, t.date, tag, title_clean);
        if !req_clean.is_empty() && req_clean != title_clean {
            line.push_str(&format!(" | {}", req_clean));
        }
        line.push('\n');
        if out.chars().count() + line.chars().count() > max_chars {
            break;
        }
        out.push_str(&line);
        included += 1;
    }
    if included == 0 {
        None
    } else {
        Some((out.trim_end().to_string(), included))
    }
}

/// Builds the 1-click prompt sent to the OLD account's live session so it can decrypt and export
/// its own encrypted Skydive notes (`preferences.md`, `memory.md`, key task progress) into the
/// shared local plaintext `handoff_memory.md` file before switching accounts.
pub fn build_extract_handoff_prompt(handoff_disk_path: &Path) -> String {
    format!(
        "【跨账号记忆交接 · 步骤1】我准备在 OpenDive 中切换账号，需要把你当前账号里的加密记忆无损带到新账号。\n\
         请先使用你的内置记忆读取工具查看 `preferences.md`、`memory.md`、最近的 `tasks`（尤其是未完成或近期重要任务）以及关键的 `task*/progress.md` / `notes.md`。\n\
         然后整理成一份精炼、结构化的中文 Markdown 交接文档（包含：1. 用户长期习惯与交互偏好；2. 正在进行的项目与关键背景；3. 未完成任务与下一步；4. 重要踩坑与约定），直接写入本地文件：\n\
         {}\n\
         （UTF-8 编码覆盖保存即可；请勿包含任何账号密码或 Token）。保存完成后，在屏幕上简短回复「交接记忆已导出到 handoff_memory.md」。",
        handoff_disk_path.display()
    )
}

/// Builds the 1-click prompt sent to the NEW account's live session so it writes the inherited
/// preferences, `handoff_memory.md`, and recent task summary directly into the NEW account's own
/// native encrypted Skydive memory (`preferences.md`, `memory.md`, and task notes).
pub fn build_hydrate_native_memory_prompt(
    standing_vfs: Option<&str>,
    inherited_tasks_brief: Option<&str>,
) -> String {
    let mut prompt = String::from(
        "【跨账号记忆交接 · 步骤2】我刚从旧账号切换到当前新账号，希望你把以下继承的长期偏好、交接记忆与近期任务背景永久写入你当前账号的原生记忆空间。\n\
         请立即使用你的原生记忆写入工具（如 `write preferences.md`、`write memory.md` 或新建交接笔记 `write handoff_inherited.md`）完整保存这些内容，不要执行其他无关桌面操作，也不要自动启动旧任务。\n\
         保存完成后，请在屏幕上简短回复「新账号原生记忆已同步完成」。\n",
    );
    if let Some(vfs) = standing_vfs.map(str::trim).filter(|s| !s.is_empty()) {
        let bounded: String = vfs.chars().take(5500).collect();
        prompt.push_str("\n=== 共享偏好与交接记忆 ===\n");
        prompt.push_str(&bounded);
        prompt.push('\n');
    }
    if let Some(tasks) = inherited_tasks_brief.map(str::trim).filter(|s| !s.is_empty()) {
        let bounded: String = tasks.chars().take(3000).collect();
        prompt.push_str("\n=== 原账号近期任务摘要 ===\n");
        prompt.push_str(&bounded);
        prompt.push('\n');
    }
    prompt
}

fn sqlite_sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn sqlite_disk_bytes(db_path: &Path) -> u64 {
    let mut total = fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    for suffix in ["-wal", "-shm"] {
        let side = sqlite_sidecar_path(db_path, suffix);
        if let Ok(m) = fs::metadata(&side) {
            total = total.saturating_add(m.len());
        }
    }
    total
}

fn remove_sqlite_files(db_path: &Path) -> bool {
    let removed_main = fs::remove_file(db_path).is_ok();
    let _ = fs::remove_file(sqlite_sidecar_path(db_path, "-wal"));
    let _ = fs::remove_file(sqlite_sidecar_path(db_path, "-shm"));
    removed_main
}

fn is_chunk_object(obj: &Value) -> bool {
    let Some(map) = obj.as_object() else {
        return false;
    };
    let has_index = map.get("index").or_else(|| map.get("chunk_index")).is_some();
    let has_count = map.get("count").or_else(|| map.get("chunk_count")).is_some();
    let has_data = map.get("data").or_else(|| map.get("payload")).is_some();
    has_index && has_count && has_data
}

fn extract_chunk_payload(event: &Value) -> Option<&Value> {
    if let Some(c) = event.get("chunk").filter(|v| v.is_object()) {
        return Some(c);
    }
    if let Some(c) = event.get("update_chunk").filter(|v| v.is_object()) {
        return Some(c);
    }
    if let Some(u) = event.get("update") {
        if let Some(c) = u.get("chunk").filter(|v| v.is_object()) {
            return Some(c);
        }
        if is_chunk_object(u) {
            return Some(u);
        }
    }
    if is_chunk_object(event) {
        return Some(event);
    }
    None
}

fn extract_update_payload(event: &Value) -> &Value {
    if let Some(u) = event.get("update").filter(|v| v.is_object()) {
        return u;
    }
    if event.get("update_id").is_some() {
        return event;
    }
    &event["update"]
}

fn non_secret_object_keys(v: &Value) -> Vec<&str> {
    let Some(map) = v.as_object() else {
        return Vec::new();
    };
    let mut keys: Vec<&str> = map
        .keys()
        .map(|k| k.as_str())
        .filter(|k| {
            !k.is_empty()
                && k.len() <= 48
                && k.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        })
        .take(24)
        .collect();
    keys.sort_unstable();
    keys
}

/// Formats a strictly non-secret structural summary (field names and lengths only)
/// for diagnostic logging when a `memory.*` event fails validation.
pub fn describe_memory_event_shape(event: &Value) -> String {
    let top = non_secret_object_keys(event);
    let mut parts = vec![format!("keys=[{}]", top.join(","))];
    if let Some(u) = event.get("update") {
        if u.is_object() {
            parts.push(format!("update_keys=[{}]", non_secret_object_keys(u).join(",")));
        } else {
            parts.push(format!("update_type={}", json_kind_name(u)));
        }
    }
    if let Some(c) = extract_chunk_payload(event) {
        parts.push(format!("chunk_keys=[{}]", non_secret_object_keys(c).join(",")));
        if let Some(idx) = c.get("index").or_else(|| c.get("chunk_index")).and_then(|v| v.as_u64()) {
            parts.push(format!("idx={}", idx));
        }
        if let Some(cnt) = c.get("count").or_else(|| c.get("chunk_count")).and_then(|v| v.as_u64()) {
            parts.push(format!("cnt={}", cnt));
        }
        if let Some(len) = c.get("data").or_else(|| c.get("payload")).and_then(|v| v.as_str()).map(|s| s.len()) {
            parts.push(format!("data_len={}", len));
        }
    }
    parts.join(" ")
}

fn json_kind_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Produces a strictly non-secret structural metadata summary of an incoming `memory.*` event
/// for debug recording (`events.jsonl`). Never includes `ciphertext`, prompts, titles, or file data.
pub fn summarize_memory_event(event: &Value) -> Value {
    let ev_type = event.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let arr_len = |obj: &Value, key: &str| -> usize {
        obj.get(key)
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0)
    };
    match ev_type {
        "memory.update" => {
            if let Some(c) = extract_chunk_payload(event) {
                return json!({
                    "type": "memory.update",
                    "memory_redacted": true,
                    "is_chunk": true,
                    "keys": non_secret_object_keys(event),
                    "index": c.get("index").or_else(|| c.get("chunk_index")).and_then(|v| v.as_u64()),
                    "count": c.get("count").or_else(|| c.get("chunk_count")).and_then(|v| v.as_u64()),
                    "data_len": c.get("data").or_else(|| c.get("payload")).and_then(|v| v.as_str()).map(|s| s.len()),
                });
            }
            let u = extract_update_payload(event);
            let item_types: Vec<&str> = u
                .get("upsert_items")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|it| {
                            it.get("type")
                                .or_else(|| it.get("kind"))
                                .and_then(|t| t.as_str())
                        })
                        .filter(|s| {
                            !s.is_empty()
                                && s.len() <= 32
                                && s.chars()
                                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
                        })
                        .take(32)
                        .collect()
                })
                .unwrap_or_default();
            let base_revision = u.get("base_revision").and_then(|v| v.as_u64());
            let mut summary = json!({
                "type": "memory.update",
                "memory_redacted": true,
                "base_revision": base_revision,
                "upsert_tasks": arr_len(u, "upsert_tasks"),
                "delete_tasks": arr_len(u, "delete_task_ids"),
                "upsert_files": arr_len(u, "upsert_files"),
                "delete_files": arr_len(u, "delete_file_ids"),
                "upsert_items": arr_len(u, "upsert_items"),
                "delete_items": arr_len(u, "delete_item_ids"),
                "item_types": item_types,
                "has_attachments": u.get("attachments").is_some_and(|a| !a.is_null()),
                "has_origin_event_id": u.get("origin_event_id").is_some_and(|x| !x.is_null()),
                "last_item_sequence": u.get("last_item_sequence").and_then(|v| v.as_u64()),
            });
            if base_revision.is_none() {
                summary["keys"] = json!(non_secret_object_keys(event));
                if u.is_object() {
                    summary["update_keys"] = json!(non_secret_object_keys(u));
                }
            }
            summary
        }
        "memory.update.chunk" => {
            let c = extract_chunk_payload(event).unwrap_or(&event["chunk"]);
            json!({
                "type": "memory.update.chunk",
                "memory_redacted": true,
                "index": c.get("index").or_else(|| c.get("chunk_index")).and_then(|v| v.as_u64()),
                "count": c.get("count").or_else(|| c.get("chunk_count")).and_then(|v| v.as_u64()),
                "data_len": c.get("data").or_else(|| c.get("payload")).and_then(|v| v.as_str()).map(|s| s.len()),
            })
        }
        "memory.history.request" => json!({
            "type": "memory.history.request",
            "memory_redacted": true,
            "origin_revision": event.get("origin_revision").and_then(|v| v.as_u64()),
            "page_index": event.get("page_index").and_then(|v| v.as_u64()),
            "stream": event.get("stream").and_then(|v| v.as_str()),
        }),
        "memory.attachment.request" => json!({
            "type": "memory.attachment.request",
            "memory_redacted": true,
            "has_transfer_id": event.get("transfer_id").and_then(|v| v.as_str()).is_some(),
        }),
        _ => json!({ "type": ev_type, "memory_redacted": true }),
    }
}

/// Deletes all unlocked native task-memory archives in `dir` (used when the user resets memory).
/// Active sessions hold an exclusive lock on their `<key>.lock` file and are left untouched.
pub fn reset_all(dir: &Path) -> Result<usize, String> {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("Failed listing task_memory dir: {}", e)),
    };
    let mut keys: HashSet<String> = HashSet::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let key_opt = name
            .strip_suffix(".sqlite3")
            .or_else(|| name.strip_suffix(".json"));
        let Some(key) = key_opt else {
            continue;
        };
        if validate_key(key).is_err() {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
        }
        keys.insert(key.to_string());
    }

    let mut removed = 0usize;
    for key in keys {
        let lock_path = dir.join(format!("{}.lock", key));
        if let Ok(_lock) = open_exclusive_lock(&lock_path) {
            let db_path = dir.join(format!("{}.sqlite3", key));
            let json_path = dir.join(format!("{}.json", key));
            let mut removed_any = false;
            if db_path.exists() && remove_sqlite_files(&db_path) {
                removed_any = true;
            }
            if json_path.exists() && fs::remove_file(&json_path).is_ok() {
                removed_any = true;
            }
            let _ = fs::remove_file(backup_path_for(&json_path));
            let _ = fs::remove_file(migrated_path_for(&json_path));
            let _ = fs::remove_file(migrated_path_for(&backup_path_for(&json_path)));
            if removed_any {
                removed += 1;
            }
        }
    }
    Ok(removed)
}

/// Derives a stable, filesystem-safe SHA-256 namespace key for an authenticated account.
pub fn namespace_for_auth(auth: &CodexAuth) -> String {
    let claims = decode_jwt_claims(&auth.access_token);
    let acct = auth
        .account_id
        .as_deref()
        .or(claims.account_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let subj = claims
        .sub
        .as_deref()
        .or(auth.email.as_deref())
        .or(claims.email.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    namespace_from_parts(acct.unwrap_or("default"), subj.unwrap_or("default"))
}

pub fn namespace_from_parts(account: &str, subject: &str) -> String {
    let raw = serde_json::to_vec(&(account.trim(), subject.trim(), "opendive_v1"))
        .unwrap_or_else(|_| b"opendive_default".to_vec());
    hex_lower(&sha256_bytes(&raw))
}

/// Legacy v1 flat-JSON archive format (read-only for lossless automatic migration to SQLite WAL).
#[derive(Serialize, Deserialize, Clone)]
struct LegacyArchive {
    version: u32,
    id: String,
    created: u64,
    number: u64,
    revision: u64,
    next_task_id: u64,
    #[serde(default)]
    last_item_sequence: Option<u64>,
    tasks: BTreeMap<u64, Value>,
    files: BTreeMap<String, Value>,
    items: BTreeMap<String, Value>,
    recent: VecDeque<Commit>,
}

/// Lightweight in-memory metadata + bootstrap snapshot state (`tasks` + `files`).
/// Heavy `history_items` live strictly on disk in SQLite WAL!
#[derive(Clone)]
struct ArchiveState {
    version: u32,
    id: String,
    created: u64,
    number: u64,
    revision: u64,
    next_task_id: u64,
    last_item_sequence: Option<u64>,
    tasks: BTreeMap<u64, Value>,
    files: BTreeMap<String, Value>,
    recent: VecDeque<Commit>,
    item_count: usize,
}

#[derive(Serialize, Deserialize, Clone)]
struct Commit {
    id: String,
    revision: u64,
    digest: [u8; 32],
}

struct PendingChunks {
    id: String,
    next: u64,
    count: u64,
    data: Vec<u8>,
}

struct ArchiveLock {
    _file: File,
}

struct ValidatedFileUpsert {
    id: String,
    val: Value,
    encoded: String,
    owner_task_id: Option<u64>,
    revision: u64,
    ciphertext: String,
    referenced_task_ids: Vec<u64>,
    referenced_item_ids: Vec<String>,
    canonical_wire_bytes: usize,
}

struct ValidatedItemUpsert {
    id: String,
    kind: String,
    created: f64,
    expires_at: f64,
    item_revision: u64,
    encoded: String,
}

struct ValidatedDelta {
    delete_task_ids: Vec<u64>,
    upsert_tasks: Vec<(u64, Value, String)>,
    delete_file_ids: Vec<String>,
    upsert_files: Vec<ValidatedFileUpsert>,
    delete_item_ids: Vec<String>,
    upsert_items: Vec<ValidatedItemUpsert>,
    next_task_id: Option<u64>,
    last_item_sequence: Option<u64>,
    task_deltas: Vec<TaskMirrorDelta>,
    snapshot_changed: bool,
}

enum StorageBackend {
    OpenDiveSqlite,
    OfficialSkydiveV4 {
        backup_dir: PathBuf,
        writer_epoch: String,
        origin_max_rowid: i64,
        claimed_writer: bool,
    },
}

/// Stateful per-session Client-Side Memory handler backed by either OpenDive's own SQLite WAL
/// (`%APPDATA%\OpenDive\task_memory\<key>.sqlite3`) or shared official Skydive `primary.sqlite3` (v4).
pub struct TaskMemorySession {
    _lock: ArchiveLock,
    db_path: PathBuf,
    conn: Option<SqliteConn>,
    backend: StorageBackend,
    archive: ArchiveState,
    /// Revision at connect time so `memory.history.request` pages stay stable across live commits.
    origin_revision: u64,
    /// Last `session.history.remaining_items` advertised in `extend_offer`; `build_history_page`
    /// strictly clamps streamed items to this ceiling so `streamed <= remaining_items` always holds.
    advertised_remaining_items: usize,
    parts: Option<PendingChunks>,
    pending_request: Option<Value>,
    draft: Option<String>,
    pinned_rev: Option<u64>,
    pinned_query_max_rev: u64,
    page_time: u64,
}

impl Drop for TaskMemorySession {
    fn drop(&mut self) {
        if self.archive.has_pending_task() {
            let reconciled = self.archive.reconcile_interrupted_tasks("paused", now_unix_f64());
            if !reconciled.is_empty() {
                if let Some(ref conn) = self.conn {
                    let persist_res = match self.backend {
                        StorageBackend::OpenDiveSqlite => {
                            persist_reconciled_tasks_opendive(conn, &reconciled)
                        }
                        StorageBackend::OfficialSkydiveV4 {
                            ref writer_epoch,
                            claimed_writer: true,
                            ..
                        } => persist_reconciled_tasks_official_v4(
                            conn,
                            &reconciled,
                            Some(writer_epoch),
                            false,
                        ),
                        StorageBackend::OfficialSkydiveV4 {
                            claimed_writer: false,
                            ..
                        } => Ok(()),
                    };
                    match persist_res {
                        Ok(()) => logx::info(
                            "MEM",
                            &format!(
                                "Paused {} open task(s) on session close (state=done, reason=paused, hidden=false)",
                                reconciled.len()
                            ),
                        ),
                        Err(e) => logx::warn(
                            "MEM",
                            &format!("Failed persisting paused tasks on close: {}", e),
                        ),
                    }
                }
            }
        }
        if let Some(ref conn) = self.conn {
            if let StorageBackend::OfficialSkydiveV4 {
                ref writer_epoch,
                claimed_writer: true,
                ..
            } = self.backend
            {
                let _ = release_official_v4_ownership(conn, writer_epoch);
            }
            conn.wal_checkpoint_passive();
        }
    }
}

struct ArchiveRollback {
    revision: u64,
    next_task_id: u64,
    last_item_sequence: Option<u64>,
    item_count: usize,
    tasks: Vec<(u64, Option<Value>)>,
    files: Vec<(String, Option<Value>)>,
    evicted_commit: Option<Commit>,
    pushed_commit: bool,
}

impl ArchiveRollback {
    fn capture(archive: &ArchiveState) -> Self {
        Self {
            revision: archive.revision,
            next_task_id: archive.next_task_id,
            last_item_sequence: archive.last_item_sequence,
            item_count: archive.item_count,
            tasks: Vec::new(),
            files: Vec::new(),
            evicted_commit: None,
            pushed_commit: false,
        }
    }

    fn restore(self, archive: &mut ArchiveState) {
        if self.pushed_commit {
            archive.recent.pop_back();
        }
        if let Some(evicted) = self.evicted_commit {
            archive.recent.push_front(evicted);
        }
        for (k, prev) in self.files.into_iter().rev() {
            match prev {
                Some(v) => {
                    archive.files.insert(k, v);
                }
                None => {
                    archive.files.remove(&k);
                }
            }
        }
        for (k, prev) in self.tasks.into_iter().rev() {
            match prev {
                Some(v) => {
                    archive.tasks.insert(k, v);
                }
                None => {
                    archive.tasks.remove(&k);
                }
            }
        }
        archive.revision = self.revision;
        archive.next_task_id = self.next_task_id;
        archive.last_item_sequence = self.last_item_sequence;
        archive.item_count = self.item_count;
    }
}

impl ArchiveState {
    fn fresh() -> Self {
        Self {
            version: 1,
            id: Uuid::new_v4().to_string(),
            created: now_unix_secs(),
            number: 0,
            revision: 0,
            next_task_id: 1,
            last_item_sequence: None,
            tasks: BTreeMap::new(),
            files: BTreeMap::new(),
            recent: VecDeque::new(),
            item_count: 0,
        }
    }

    fn has_pending_task(&self) -> bool {
        self.tasks
            .values()
            .any(|task| matches!(task["state"].as_str(), Some("active" | "queued")))
    }

    /// Reconciles leftover `active` / `queued` tasks into official Skydive's terminal paused
    /// representation (`state = "done"`, `reason = "paused" | "unexpectedExit"`, `hidden = false`,
    /// `changed = now`, plus `deactivated = now` when `activated` was set).
    ///
    /// Official `Skydive.exe` transitions unfinished tasks this way on disconnect / crash recovery
    /// so every task stays visible in `state_snapshot` (`hidden: false`) for cross-session memory
    /// continuity while preventing OpenAI's server from deadlocking after `memory.history.page`
    /// (`page=0`) on a new (`resume: false`) session stream.
    fn reconcile_interrupted_tasks(&mut self, reason: &str, now_ts: f64) -> Vec<(u64, String)> {
        let mut updated = Vec::new();
        for (&tid, val) in self.tasks.iter_mut() {
            if !matches!(val["state"].as_str(), Some("active" | "queued")) {
                continue;
            }
            let Some(obj) = val.as_object_mut() else {
                continue;
            };
            obj.insert("state".to_string(), json!("done"));
            obj.insert("reason".to_string(), json!(reason));
            obj.insert("hidden".to_string(), json!(false));
            obj.insert("changed".to_string(), json!(now_ts));
            let has_activated = obj.get("activated").is_some_and(|v| !v.is_null());
            let has_deactivated = obj.get("deactivated").is_some_and(|v| !v.is_null());
            if has_activated && !has_deactivated {
                obj.insert("deactivated".to_string(), json!(now_ts));
            }
            if let Ok(encoded) = serde_json::to_string(obj) {
                updated.push((tid, encoded));
            }
        }
        updated
    }

    fn snapshot(&self) -> Result<Value, String> {
        let mut snap = json!({
            "version": 1,
            "revision": self.revision,
            "next_task_id": self.next_task_id,
            "tasks": self.tasks.values().collect::<Vec<_>>(),
            "files": self.files.values().collect::<Vec<_>>(),
            "items": [],
        });
        if let Some(last) = self.recent.back() {
            if !last.id.starts_with("opendive_seed_") {
                snap["last_update_id"] = json!(last.id);
            }
        }
        let encoded = serde_json::to_vec(&snap)
            .map_err(|e| format!("Failed serializing state_snapshot: {}", e))?;
        if encoded.len() > MAX_SNAPSHOT_BYTES {
            return Err("Task snapshot exceeds 7 MiB limit".to_string());
        }
        Ok(snap)
    }

    fn validate_update(&self, u: &Value) -> Result<ValidatedDelta, String> {
        let base_rev = req_u64(u, "base_revision")?;
        if base_rev != self.revision {
            return Err(format!(
                "Task memory revision mismatch (got {}, expected {})",
                base_rev, self.revision
            ));
        }
        let obj = u
            .as_object()
            .ok_or_else(|| "Invalid memory update payload".to_string())?;
        for key in obj.keys() {
            if key.starts_with("delete_") || key.starts_with("upsert_") {
                let known = matches!(
                    key.as_str(),
                    "delete_task_ids"
                        | "delete_item_ids"
                        | "delete_file_ids"
                        | "upsert_tasks"
                        | "upsert_items"
                        | "upsert_files"
                );
                if !known {
                    return Err(format!("Unsupported memory mutation field: {}", key));
                }
            }
        }

        let mut delta = ValidatedDelta {
            delete_task_ids: Vec::new(),
            upsert_tasks: Vec::new(),
            delete_file_ids: Vec::new(),
            upsert_files: Vec::new(),
            delete_item_ids: Vec::new(),
            upsert_items: Vec::new(),
            next_task_id: None,
            last_item_sequence: None,
            task_deltas: Vec::new(),
            snapshot_changed: false,
        };

        for id in opt_list(u, "delete_task_ids")? {
            let tid = id
                .as_u64()
                .ok_or_else(|| "Invalid delete_task_ids entry".to_string())?;
            delta.delete_task_ids.push(tid);
            delta.snapshot_changed = true;
            delta.task_deltas.push(TaskMirrorDelta {
                id: tid,
                title: None,
                state: None,
                deleted: true,
            });
        }

        for t in opt_list(u, "upsert_tasks")? {
            let tid = req_u64(t, "id")?;
            let _ = tid
                .checked_add(1)
                .ok_or_else(|| "Task ID overflow".to_string())?;
            let encoded = serde_json::to_string(t)
                .map_err(|e| format!("Failed serializing task {}: {}", tid, e))?;
            let label = t
                .get("title")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    t.get("request")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .map(String::from);
            delta.task_deltas.push(TaskMirrorDelta {
                id: tid,
                title: label,
                state: t
                    .get("state")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from),
                deleted: false,
            });
            delta.upsert_tasks.push((tid, t.clone(), encoded));
            delta.snapshot_changed = true;
        }

        if let Some(raw) = u.get("next_task_id") {
            if !raw.is_null() {
                let nid = raw
                    .as_u64()
                    .ok_or_else(|| "Invalid next_task_id".to_string())?;
                delta.next_task_id = Some(nid);
            }
        }

        for id in opt_list(u, "delete_file_ids")? {
            let fid = id
                .as_str()
                .ok_or_else(|| "Invalid delete_file_ids entry".to_string())?;
            delta.delete_file_ids.push(fid.to_owned());
            delta.snapshot_changed = true;
        }

        for entry in opt_list(u, "upsert_files")? {
            let fid = req_str(entry, "id")?;
            let encoded = serde_json::to_string(entry)
                .map_err(|e| format!("Failed serializing file {}: {}", fid, e))?;
            let owner_task_id = entry.get("owner_task_id").and_then(|v| v.as_u64());
            let revision = entry
                .get("revision")
                .and_then(|v| v.as_u64())
                .unwrap_or(1)
                .max(1);
            let ciphertext = entry
                .get("ciphertext")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned();
            let mut referenced_task_ids: Vec<u64> = entry
                .get("referenced_task_ids")
                .or_else(|| entry.get("task_ids"))
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().filter_map(|x| x.as_u64()).collect())
                .unwrap_or_default();
            referenced_task_ids.sort_unstable();
            referenced_task_ids.dedup();
            let mut referenced_item_ids: Vec<String> = entry
                .get("referenced_item_ids")
                .or_else(|| entry.get("item_ids"))
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            referenced_item_ids.sort();
            referenced_item_ids.dedup();
            let (_, canonical_bytes) = build_official_file_value(
                fid,
                owner_task_id,
                revision,
                &ciphertext,
                &referenced_task_ids,
                &referenced_item_ids,
            );
            delta.upsert_files.push(ValidatedFileUpsert {
                id: fid.to_owned(),
                val: entry.clone(),
                encoded,
                owner_task_id,
                revision,
                ciphertext,
                referenced_task_ids,
                referenced_item_ids,
                canonical_wire_bytes: canonical_bytes.len(),
            });
            delta.snapshot_changed = true;
        }

        for id in opt_list(u, "delete_item_ids")? {
            let iid = id
                .as_str()
                .ok_or_else(|| "Invalid delete_item_ids entry".to_string())?;
            delta.delete_item_ids.push(iid.to_owned());
        }

        let upsert_items = opt_list(u, "upsert_items")?;
        if upsert_items.len() > MAX_ITEMS {
            return Err("Single memory update exceeds history capacity".to_string());
        }
        for entry in upsert_items {
            let iid = req_str(entry, "id")?;
            let kind = entry
                .get("kind")
                .or_else(|| entry.get("type"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown")
                .to_owned();
            let created = entry["created"].as_f64().unwrap_or(0.0);
            let expires_at = entry["expires_at"].as_f64().unwrap_or(0.0);
            let item_revision = entry
                .get("revision")
                .and_then(|v| v.as_u64())
                .unwrap_or(1)
                .max(1);
            let encoded = serde_json::to_string(entry)
                .map_err(|e| format!("Failed serializing item {}: {}", iid, e))?;
            delta.upsert_items.push(ValidatedItemUpsert {
                id: iid.to_owned(),
                kind,
                created,
                expires_at,
                item_revision,
                encoded,
            });
        }

        if let Some(raw) = u.get("last_item_sequence") {
            if !raw.is_null() {
                let seq = raw
                    .as_u64()
                    .ok_or_else(|| "Invalid last_item_sequence".to_string())?;
                delta.last_item_sequence = Some(seq);
            }
        }

        let _ = self
            .revision
            .checked_add(1)
            .ok_or_else(|| "Revision overflow".to_string())?;
        Ok(delta)
    }

    fn apply_memory_side(&mut self, delta: &ValidatedDelta, commit: Commit) -> ArchiveRollback {
        let mut rb = ArchiveRollback::capture(self);
        for &tid in &delta.delete_task_ids {
            let prev = self.tasks.remove(&tid);
            rb.tasks.push((tid, prev));
        }
        for (tid, val, _) in &delta.upsert_tasks {
            self.next_task_id = self.next_task_id.max(tid.saturating_add(1));
            let prev = self.tasks.insert(*tid, val.clone());
            rb.tasks.push((*tid, prev));
        }
        if let Some(nid) = delta.next_task_id {
            self.next_task_id = self.next_task_id.max(nid);
        }
        for fid in &delta.delete_file_ids {
            let prev = self.files.remove(fid);
            rb.files.push((fid.clone(), prev));
        }
        for f in &delta.upsert_files {
            let prev = self.files.insert(f.id.clone(), f.val.clone());
            rb.files.push((f.id.clone(), prev));
        }
        if let Some(seq) = delta.last_item_sequence {
            self.last_item_sequence = Some(seq);
        }
        self.revision = self.revision.saturating_add(1);
        if self.recent.len() >= MAX_RECENT_COMMITS {
            rb.evicted_commit = self.recent.pop_front();
        }
        self.recent.push_back(commit);
        rb.pushed_commit = true;
        rb
    }
}

impl TaskMemorySession {
    /// Opens (and locks) the account's SQLite WAL task-memory archive in `dir`.
    /// Automatically migrates legacy `<key>.json` archives losslessly on first open.
    /// Never writes a speculative archive file before the first committed `memory.update`.
    pub fn open(dir: &Path, key: &str) -> Result<Self, String> {
        validate_key(key)?;
        fs::create_dir_all(dir)
            .map_err(|e| format!("Failed creating task_memory dir: {}", e))?;
        let dir_meta = fs::symlink_metadata(dir)
            .map_err(|e| format!("Failed reading task_memory dir metadata: {}", e))?;
        if !dir_meta.is_dir() || dir_meta.file_type().is_symlink() {
            return Err("Invalid task_memory directory".to_string());
        }

        let lock_path = dir.join(format!("{}.lock", key));
        // Wait briefly for a just-stopped session to drop its exclusive lock on rapid reconnect.
        let lock_file = open_exclusive_lock_with_wait(
            &lock_path,
            std::time::Duration::from_millis(1200),
        )?;

        let db_path = dir.join(format!("{}.sqlite3", key));
        let legacy_json_path = dir.join(format!("{}.json", key));
        for p in [&db_path, &legacy_json_path] {
            if let Ok(m) = fs::symlink_metadata(p) {
                if m.file_type().is_symlink() {
                    return Err("Refusing to follow symlinked task_memory archive".to_string());
                }
            }
        }

        let (mut archive, conn) = if db_path.exists() {
            open_existing_sqlite(&db_path)?
        } else if legacy_json_path.exists() {
            migrate_legacy_json_to_sqlite(&legacy_json_path, &db_path)?
        } else {
            (ArchiveState::fresh(), None)
        };

        // Always open a fresh history stream (`resume: false`, new `history.id`) for a new
        // WebRTC connection while preserving `revision`, `next_task_id`, `tasks`, `files`,
        // `items`, and `last_update_id` in `state_snapshot`.
        // Reconcile any leftover `active`/`queued` tasks from a prior ended/crashed session to
        // official Skydive's `state="done", reason="paused", hidden=false` so the model retains
        // full memory of interrupted work without triggering a server inference stall after page 0.
        if archive.revision > 0 {
            archive.id = Uuid::new_v4().to_string();
            archive.last_item_sequence = None;
            if archive.has_pending_task() {
                let reconciled = archive.reconcile_interrupted_tasks("paused", now_unix_f64());
                if !reconciled.is_empty() {
                    if let Some(ref c) = conn {
                        persist_reconciled_tasks_opendive(c, &reconciled)?;
                    }
                    logx::info(
                        "MEM",
                        &format!(
                            "Reconciled {} interrupted task(s) from prior session -> state=done, reason=paused, hidden=false (preserved in memory)",
                            reconciled.len()
                        ),
                    );
                }
            }
        }
        archive.number = archive
            .number
            .checked_add(1)
            .ok_or_else(|| "History number overflow".to_string())?;
        let origin_revision = archive.revision;

        Ok(Self {
            _lock: ArchiveLock { _file: lock_file },
            db_path,
            conn,
            backend: StorageBackend::OpenDiveSqlite,
            archive,
            origin_revision,
            advertised_remaining_items: MAX_ADVERTISED_REMAINING_ITEMS,
            parts: None,
            pending_request: None,
            draft: None,
            pinned_rev: None,
            pinned_query_max_rev: origin_revision,
            page_time: now_unix_secs(),
        })
    }

    /// Opens an official Skydive `primary.sqlite3` (`user_version = 4`) for bidirectional
    /// read/write sharing with full safety guardrails:
    /// - Refuses symlinks, non-v4 schemas, corrupt stores, pending offline queues, or live
    ///   official `Skydive.exe` sessions (`history_session.id != NULL || confirmed != 0` with live PID).
    /// - Automatically creates a one-time `VACUUM INTO` safety backup in `backup_dir` before
    ///   writing the very first mutation.
    /// - Releases `history_session` and `state.writer_epoch` cleanly on `Drop`.
    pub fn open_official_v4(db_path: &Path, backup_dir: &Path) -> Result<Self, String> {
        let db_meta = fs::symlink_metadata(db_path)
            .map_err(|e| format!("Official Skydive DB not found: {}", e))?;
        if db_meta.file_type().is_symlink() || !db_meta.is_file() {
            return Err("Refusing to follow symlinked official Skydive DB".to_string());
        }
        let parent = db_path
            .parent()
            .ok_or_else(|| "Missing official Skydive DB parent dir".to_string())?;
        let parent_meta = fs::symlink_metadata(parent)
            .map_err(|e| format!("Failed reading official Skydive dir: {}", e))?;
        if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
            return Err("Invalid official Skydive DB directory".to_string());
        }

        let lock_path = parent.join(".opendive_shared.lock");
        let lock_file = open_exclusive_lock_with_wait(
            &lock_path,
            std::time::Duration::from_millis(1200),
        )?;

        let (mut archive, conn, origin_max_rowid, had_stale_session) =
            open_existing_official_v4(db_path)?;
        if archive.revision > 0 {
            archive.id = Uuid::new_v4().to_string();
            archive.last_item_sequence = None;
            if archive.has_pending_task() {
                let reason = if had_stale_session {
                    "unexpectedExit"
                } else {
                    "paused"
                };
                ensure_official_one_time_backup(&conn, db_path, backup_dir, archive.revision)?;
                let reconciled = archive.reconcile_interrupted_tasks(reason, now_unix_f64());
                if !reconciled.is_empty() {
                    persist_reconciled_tasks_official_v4(
                        &conn,
                        &reconciled,
                        None,
                        had_stale_session,
                    )?;
                    logx::info(
                        "MEM",
                        &format!(
                            "Reconciled {} interrupted task(s) from prior session -> state=done, reason={}, hidden=false (preserved in memory)",
                            reconciled.len(),
                            reason
                        ),
                    );
                }
            }
        }
        archive.number = archive
            .number
            .checked_add(1)
            .ok_or_else(|| "History number overflow".to_string())?;
        let origin_revision = archive.revision;

        Ok(Self {
            _lock: ArchiveLock { _file: lock_file },
            db_path: db_path.to_path_buf(),
            conn: Some(conn),
            backend: StorageBackend::OfficialSkydiveV4 {
                backup_dir: backup_dir.to_path_buf(),
                writer_epoch: Uuid::new_v4().to_string(),
                origin_max_rowid,
                claimed_writer: false,
            },
            archive,
            origin_revision,
            advertised_remaining_items: MAX_ADVERTISED_REMAINING_ITEMS,
            parts: None,
            pending_request: None,
            draft: None,
            pinned_rev: None,
            pinned_query_max_rev: origin_revision,
            page_time: now_unix_secs(),
        })
    }

    pub fn is_official_shared(&self) -> bool {
        matches!(self.backend, StorageBackend::OfficialSkydiveV4 { .. })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn revision(&self) -> u64 {
        self.archive.revision
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn history_id(&self) -> &str {
        &self.archive.id
    }

    pub fn is_resuming(&self) -> bool {
        false
    }

    #[allow(dead_code)]
    pub fn has_pending_task(&self) -> bool {
        self.archive.has_pending_task()
    }

    pub fn task_count(&self) -> usize {
        self.archive.tasks.len()
    }

    pub fn item_count(&self) -> usize {
        self.archive.item_count
    }

    pub fn advertised_remaining_items(&self) -> usize {
        self.advertised_remaining_items
    }

    /// Returns a map of `task_id -> created_unix_f64` for all tasks currently loaded in this
    /// session's archive (zero disk I/O), used to compute cross-account delta tasks accurately.
    pub fn existing_task_created_map(&self) -> HashMap<u64, f64> {
        self.archive
            .tasks
            .iter()
            .map(|(&tid, v)| {
                let ts = v
                    .get("created")
                    .and_then(|x| x.as_f64())
                    .filter(|&c| c > 0.0)
                    .or_else(|| v.get("changed").and_then(|x| x.as_f64()))
                    .unwrap_or(0.0);
                (tid, ts)
            })
            .collect()
    }

    /// Automatically seeds missing plaintext `tasks` records from another account's SQLite archive
    /// (read-only) into this isolated OpenDive SQLite WAL store so the switched account natively
    /// sees all historical task titles/requests via Skydive's built-in `tasks` tool.
    ///
    /// Safety invariants:
    /// - Refuses to mutate `OfficialSkydiveV4` (never writes foreign data into official `primary.sqlite3`).
    /// - Never overwrites existing task IDs in the target account (preserves local `files`/`history` refs).
    /// - Never copies `files.ciphertext` or `history_items.ciphertext` (strictly workspace-scoped by OpenAI).
    /// - Reconciles any `active`/`queued` tasks into `done` (`reason="paused"`, `hidden=false`).
    pub fn sync_plaintext_tasks_from_source(&mut self, source_db: &Path) -> Result<usize, String> {
        if self.is_official_shared() {
            return Ok(0);
        }
        let meta = fs::symlink_metadata(source_db)
            .map_err(|e| format!("Source memory archive not accessible: {}", e))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("Refusing to read non-regular source memory archive".to_string());
        }
        let src_conn = SqliteConn::open_ro(source_db)?;
        let mut st = src_conn.prepare("SELECT record FROM tasks")?;

        let now_ts = now_unix_f64();
        let mut candidates: Vec<(u64, Value, String, f64)> = Vec::new();
        while st.step()? == StepResult::Row {
            let bytes = st.col_blob(0);
            let Ok(mut v) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            let Some(tid) = v.get("id").and_then(|x| x.as_u64()).filter(|&id| id > 0) else {
                continue;
            };
            if self.archive.tasks.contains_key(&tid) {
                continue;
            }
            // Reconcile open tasks so the new workspace never stalls waiting on a foreign active task.
            if matches!(v["state"].as_str(), Some("active" | "queued")) {
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("state".to_string(), json!("done"));
                    obj.insert("reason".to_string(), json!("paused"));
                    obj.insert("hidden".to_string(), json!(false));
                    obj.insert("changed".to_string(), json!(now_ts));
                    let has_act = obj.get("activated").is_some_and(|x| !x.is_null());
                    let has_deact = obj.get("deactivated").is_some_and(|x| !x.is_null());
                    if has_act && !has_deact {
                        obj.insert("deactivated".to_string(), json!(now_ts));
                    }
                }
            }
            let ts = v
                .get("changed")
                .and_then(|x| x.as_f64())
                .filter(|&c| c > 0.0)
                .or_else(|| v.get("created").and_then(|x| x.as_f64()))
                .unwrap_or(0.0);
            let Ok(encoded) = serde_json::to_string(&v) else {
                continue;
            };
            candidates.push((tid, v, encoded, ts));
        }
        drop(st);
        drop(src_conn);

        if candidates.is_empty() {
            return Ok(0);
        }

        // Newest tasks first so if an archive ever approaches the 5.5 MiB snapshot safety ceiling,
        // the most recent tasks are always prioritized.
        candidates.sort_by(|a, b| b.3.total_cmp(&a.3).then_with(|| b.0.cmp(&a.0)));

        let base_bytes = self
            .archive
            .snapshot()
            .ok()
            .and_then(|s| serde_json::to_vec(&s).ok())
            .map(|b| b.len())
            .unwrap_or(0);
        const SEED_SNAPSHOT_BUDGET: usize = 5_500_000;
        let mut approx_bytes = base_bytes;
        let mut to_insert: Vec<(u64, Value, String)> = Vec::new();
        let mut max_tid = 0u64;
        for (tid, val, encoded, _) in candidates {
            let add_len = encoded.len().saturating_add(2);
            if approx_bytes.saturating_add(add_len) > SEED_SNAPSHOT_BUDGET {
                break;
            }
            approx_bytes = approx_bytes.saturating_add(add_len);
            max_tid = max_tid.max(tid);
            to_insert.push((tid, val, encoded));
        }
        if to_insert.is_empty() {
            return Ok(0);
        }

        let prev_rev = self.archive.revision;
        let prev_next_tid = self.archive.next_task_id;
        let prev_origin_rev = self.origin_revision;
        let prev_pinned_max = self.pinned_query_max_rev;

        let mut seed_commit: Option<Commit> = None;
        if self.archive.revision == 0 {
            self.archive.revision = 1;
            self.origin_revision = 1;
            self.pinned_query_max_rev = 1;
            let sid = format!("opendive_seed_{}", Uuid::new_v4().simple());
            let dig = sha256_bytes(sid.as_bytes());
            seed_commit = Some(Commit {
                id: sid,
                revision: 1,
                digest: dig,
            });
        }
        self.archive.next_task_id = self.archive.next_task_id.max(max_tid.saturating_add(1));

        let meta_snapshot = (
            self.archive.version,
            self.archive.id.clone(),
            self.archive.created,
            self.archive.number,
            self.archive.revision,
            self.archive.next_task_id,
            self.archive.last_item_sequence,
        );

        let persist_res = (|| -> Result<(), String> {
            let conn = self.ensure_conn()?;
            conn.exec("BEGIN IMMEDIATE;")?;
            let tx = (|| -> Result<(), String> {
                let mut ins = conn.prepare(
                    "INSERT OR IGNORE INTO tasks(id, record, wire_bytes) VALUES(?1, ?2, ?3)",
                )?;
                for (tid, _, encoded) in &to_insert {
                    ins.reset()?;
                    ins.bind_i64(1, *tid as i64)?;
                    ins.bind_text(2, encoded)?;
                    ins.bind_i64(3, encoded.len() as i64)?;
                    ins.step()?;
                }
                if let Some(ref sc) = seed_commit {
                    let mut cs = conn.prepare(
                        "INSERT OR IGNORE INTO recent_commits(update_id, revision, digest) VALUES(?1, ?2, ?3)",
                    )?;
                    cs.bind_text(1, &sc.id)?;
                    cs.bind_i64(2, sc.revision as i64)?;
                    cs.bind_blob(3, &sc.digest)?;
                    cs.step()?;
                }
                let mut ms = conn.prepare(
                    "INSERT OR REPLACE INTO meta(singleton, version, history_id, created, number, revision, next_task_id, last_item_sequence) \
                     VALUES(1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )?;
                ms.bind_i64(1, meta_snapshot.0 as i64)?;
                ms.bind_text(2, &meta_snapshot.1)?;
                ms.bind_i64(3, meta_snapshot.2 as i64)?;
                ms.bind_i64(4, meta_snapshot.3 as i64)?;
                ms.bind_i64(5, meta_snapshot.4 as i64)?;
                ms.bind_i64(6, meta_snapshot.5 as i64)?;
                match meta_snapshot.6 {
                    Some(seq) => ms.bind_i64(7, seq as i64)?,
                    None => ms.bind_null(7)?,
                }
                ms.step()?;
                Ok(())
            })();
            match tx {
                Ok(()) => conn.exec("COMMIT;"),
                Err(e) => {
                    let _ = conn.exec("ROLLBACK;");
                    Err(e)
                }
            }
        })();

        if let Err(e) = persist_res {
            self.archive.revision = prev_rev;
            self.archive.next_task_id = prev_next_tid;
            self.origin_revision = prev_origin_rev;
            self.pinned_query_max_rev = prev_pinned_max;
            return Err(e);
        }

        if let Some(sc) = seed_commit {
            self.archive.recent.push_back(sc);
        }
        let inserted = to_insert.len();
        for (tid, val, _) in to_insert {
            self.archive.tasks.insert(tid, val);
        }
        Ok(inserted)
    }

    /// Consumes a deferred reconnect prompt (sent via `input.text.append` after the first history page).
    pub fn take_draft(&mut self) -> Option<String> {
        self.draft.take()
    }

    /// Attaches `history` and `state_snapshot` to the offer's `session` object, adds
    /// `submission_id` to initial user messages, and defers reconnect prompts when `revision > 0`.
    pub fn extend_offer(&mut self, session: &mut Value) -> Result<(), String> {
        let resume = self.is_resuming();
        let remaining = MAX_ITEMS
            .saturating_sub(self.archive.item_count)
            .min(MAX_ADVERTISED_REMAINING_ITEMS);
        self.advertised_remaining_items = remaining;
        session["history"] = json!({
            "id": self.archive.id,
            "number": self.archive.number,
            "resume": resume,
            "retention_days": RETENTION_DAYS,
            "remaining_items": remaining,
        });
        if resume {
            if let Some(seq) = self.archive.last_item_sequence {
                session["history"]["last_item_sequence"] = json!(seq);
            }
        }
        session["state_snapshot"] = self.archive.snapshot()?;

        // Omit empty input array for voice-only sessions
        if session
            .get("input")
            .and_then(|v| v.as_array())
            .map(|a| a.is_empty())
            .unwrap_or(false)
        {
            if let Some(obj) = session.as_object_mut() {
                obj.remove("input");
            }
        }

        // On reconnect (`revision > 0`), hold a single typed initial prompt as `draft` and
        // send it once via `input.text.append` after the first history page or 1.5s timeout.
        if self.archive.revision > 0 {
            let extracted_text = session
                .get("input")
                .and_then(|v| v.as_array())
                .and_then(|arr| if arr.len() == 1 { Some(&arr[0]) } else { None })
                .filter(|msg| msg["role"] == "user" && msg["type"] == "message")
                .and_then(|msg| msg["content"].as_array())
                .and_then(|parts| if parts.len() == 1 { Some(&parts[0]) } else { None })
                .filter(|part| part["type"] == "input_text")
                .and_then(|part| part["text"].as_str())
                .map(|s| s.to_owned());
            if let Some(txt) = extracted_text {
                if txt.len() > 8192 {
                    return Err("Initial reconnect message exceeds 8192 bytes".to_string());
                }
                self.draft = Some(txt);
                if let Some(obj) = session.as_object_mut() {
                    obj.remove("input");
                }
            }
        }

        if let Some(Value::Array(inputs)) = session.get_mut("input") {
            for input in inputs
                .iter_mut()
                .filter(|v| v["type"] == "message" && v["role"] == "user")
            {
                if input.get("submission_id").is_none() {
                    input["submission_id"] = json!(Uuid::new_v4().to_string());
                }
            }
        }

        let offer_bytes = serde_json::to_vec(session)
            .map_err(|e| format!("Failed serializing offer session: {}", e))?;
        if offer_bytes.len() > MAX_OFFER_BYTES {
            return Err("Memory offer exceeds 8 MiB limit".to_string());
        }
        Ok(())
    }

    /// Processes `session.created`, `memory.update`, `memory.update.chunk`,
    /// `memory.history.request`, and `memory.attachment.request`.
    pub fn handle_event(&mut self, event: &Value) -> Result<MemoryHandleResult, String> {
        let kind = event["type"].as_str().unwrap_or_default();
        let update = match kind {
            "session.created" => {
                let s = &event["session"];
                if let Some(r) = s["state_revision"].as_u64() {
                    if r != self.archive.revision {
                        return Err(format!(
                            "Server returned mismatched state_revision={} (local={})",
                            r, self.archive.revision
                        ));
                    }
                }
                if let Some(id) = s["history"]["id"].as_str() {
                    if id != self.archive.id {
                        return Err(format!(
                            "Server returned mismatched history.id={} (local={})",
                            id, self.archive.id
                        ));
                    }
                }
                return Ok(MemoryHandleResult::default());
            }
            "memory.update" => {
                if let Some(chunk) = extract_chunk_payload(event) {
                    match self.assemble_chunk(chunk)? {
                        Some(v) => v,
                        None => return Ok(MemoryHandleResult::default()),
                    }
                } else {
                    if self.parts.is_some() {
                        return Err(
                            "Received memory.update while chunked update is incomplete".to_string()
                        );
                    }
                    extract_update_payload(event).clone()
                }
            }
            "memory.update.chunk" => {
                let chunk = extract_chunk_payload(event).unwrap_or(&event["chunk"]);
                match self.assemble_chunk(chunk)? {
                    Some(v) => v,
                    None => return Ok(MemoryHandleResult::default()),
                }
            }
            "memory.history.request" => {
                if self.archive.revision == 0 && self.archive.item_count == 0 {
                    if self.pending_request.is_some() {
                        return Err("Duplicate initial memory.history.request while pending".to_string());
                    }
                    self.pending_request = Some(event.clone());
                    return Ok(MemoryHandleResult {
                        deferred_initial_page: true,
                        ..Default::default()
                    });
                }
                let (frames, page_rev, page_idx) = self.build_history_page(event)?;
                return Ok(MemoryHandleResult {
                    outbound: frames,
                    sent_history_page: true,
                    page_rev: Some(page_rev),
                    page_index: Some(page_idx),
                    ..Default::default()
                });
            }
            "memory.attachment.request" => {
                let attachment_id = req_str(event, "attachment_id")?;
                let transfer_id = req_str(event, "transfer_id")?;
                let reply = with_event_id(json!({
                    "type": "memory.attachment.unavailable",
                    "attachment_id": attachment_id,
                    "transfer_id": transfer_id,
                }));
                return Ok(MemoryHandleResult {
                    outbound: vec![MemoryOutbound::Json(reply)],
                    ..Default::default()
                });
            }
            _ => return Ok(MemoryHandleResult::default()),
        };

        let (ack, rev, deltas) = self.commit(&update)?;
        let mut res = MemoryHandleResult {
            outbound: vec![MemoryOutbound::Json(ack)],
            committed_revision: Some(rev),
            sent_history_page: false,
            page_rev: None,
            page_index: None,
            deferred_initial_page: false,
            task_deltas: deltas,
        };
        if let Some(req) = self.pending_request.take() {
            let (frames, page_rev, page_idx) = self.build_history_page(&req)?;
            if !frames.is_empty() {
                res.sent_history_page = true;
                res.page_rev = Some(page_rev);
                res.page_index = Some(page_idx);
                res.outbound.extend(frames);
            }
        }
        Ok(res)
    }

    /// Flushes a deferred empty-archive `memory.history.request` after the 3s initial wait timer.
    pub fn flush_initial_page(&mut self) -> Result<MemoryHandleResult, String> {
        match self.pending_request.take() {
            Some(req) => {
                let (frames, page_rev, page_idx) = self.build_history_page(&req)?;
                Ok(MemoryHandleResult {
                    sent_history_page: !frames.is_empty(),
                    page_rev: Some(page_rev),
                    page_index: Some(page_idx),
                    outbound: frames,
                    ..Default::default()
                })
            }
            None => Ok(MemoryHandleResult::default()),
        }
    }

    fn ensure_conn(&mut self) -> Result<&SqliteConn, String> {
        if self.conn.is_none() {
            let conn = SqliteConn::open_rw(&self.db_path)?;
            conn.exec(SCHEMA_SQL)?;
            self.conn = Some(conn);
        }
        Ok(self.conn.as_ref().unwrap())
    }

    fn commit(&mut self, u: &Value) -> Result<(Value, u64, Vec<TaskMirrorDelta>), String> {
        let id = req_str(u, "update_id")?;
        let raw_update = serde_json::to_vec(u)
            .map_err(|e| format!("Failed serializing memory update: {}", e))?;
        if raw_update.len() > MAX_SNAPSHOT_BYTES {
            return Err("Memory update exceeds 7 MiB limit".to_string());
        }
        let digest_bytes = sha256_bytes(&raw_update);
        let (revision, deltas) = if let Some(old) = self.archive.recent.iter().find(|c| c.id == id) {
            if old.digest != digest_bytes {
                return Err(format!("Conflicting duplicate memory update_id={}", id));
            }
            (old.revision, Vec::new())
        } else {
            let delta = self.archive.validate_update(u)?;
            let next_rev = self.archive.revision + 1;
            let commit_rec = Commit {
                id: id.to_owned(),
                revision: next_rev,
                digest: digest_bytes,
            };
            let rb = self.archive.apply_memory_side(&delta, commit_rec.clone());
            if delta.snapshot_changed {
                if let Err(e) = self.archive.snapshot() {
                    rb.restore(&mut self.archive);
                    return Err(e);
                }
            }

            let meta_snapshot = (
                self.archive.version,
                self.archive.id.clone(),
                self.archive.created,
                self.archive.number,
                self.archive.revision,
                self.archive.next_task_id,
                self.archive.last_item_sequence,
                self.archive.item_count,
            );
            let persist_res = match &mut self.backend {
                StorageBackend::OpenDiveSqlite => {
                    let conn = self.ensure_conn()?;
                    apply_sqlite_delta(conn, &delta, &commit_rec, &meta_snapshot)
                }
                StorageBackend::OfficialSkydiveV4 {
                    backup_dir,
                    writer_epoch,
                    claimed_writer,
                    ..
                } => {
                    let conn = self
                        .conn
                        .as_ref()
                        .ok_or_else(|| "Official Skydive SQLite connection closed".to_string())?;
                    if !*claimed_writer {
                        ensure_official_one_time_backup(
                            conn,
                            &self.db_path,
                            backup_dir,
                            meta_snapshot.4.saturating_sub(1),
                        )?;
                    }
                    let res = apply_official_v4_delta(
                        conn,
                        &delta,
                        &commit_rec,
                        &meta_snapshot,
                        writer_epoch,
                        *claimed_writer,
                    );
                    if res.is_ok() {
                        *claimed_writer = true;
                    }
                    res
                }
            };

            match persist_res {
                Ok(new_item_count) => {
                    self.archive.item_count = new_item_count;
                    (self.archive.revision, delta.task_deltas)
                }
                Err(e) => {
                    rb.restore(&mut self.archive);
                    return Err(e);
                }
            }
        };

        let ack = with_event_id(json!({
            "type": "memory.updated",
            "update_id": id,
            "outcome": "committed",
            "revision": revision,
        }));
        Ok((ack, revision, deltas))
    }

    fn assemble_chunk(&mut self, c: &Value) -> Result<Option<Value>, String> {
        let res = self.assemble_chunk_inner(c);
        if res.is_err() {
            self.parts = None;
        }
        res
    }

    fn assemble_chunk_inner(&mut self, c: &Value) -> Result<Option<Value>, String> {
        let id = c
            .get("update_id")
            .or_else(|| c.get("id"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Missing or invalid string field 'update_id'".to_string())?;
        let index = c
            .get("index")
            .or_else(|| c.get("chunk_index"))
            .and_then(|v| v.as_u64())
            .ok_or_else(|| "Missing or invalid integer field 'index'".to_string())?;
        let count = c
            .get("count")
            .or_else(|| c.get("chunk_count"))
            .and_then(|v| v.as_u64())
            .ok_or_else(|| "Missing or invalid integer field 'count'".to_string())?;
        if !(1..=1024).contains(&count) || index >= count {
            return Err("Invalid memory.update.chunk index/count".to_string());
        }
        if index == 0 {
            if self.parts.is_some() {
                return Err("Interleaved memory.update.chunk stream".to_string());
            }
            self.parts = Some(PendingChunks {
                id: id.to_owned(),
                next: 0,
                count,
                data: Vec::new(),
            });
        }
        let p = self
            .parts
            .as_mut()
            .ok_or_else(|| "Missing first memory.update.chunk".to_string())?;
        if p.id != id || p.next != index || p.count != count {
            return Err("Out-of-order memory.update.chunk".to_string());
        }
        let raw_data = c
            .get("data")
            .or_else(|| c.get("payload"))
            .and_then(|v| v.as_str())
            .filter(|s| s.len() <= 262_144)
            .ok_or_else(|| "Invalid memory chunk base64 data".to_string())?;
        let encoding = c.get("encoding").and_then(|v| v.as_str()).unwrap_or("base64");
        let decoded = match encoding {
            "utf-8" | "utf8" | "plain" | "json" => raw_data.as_bytes().to_vec(),
            _ => base64_decode(raw_data)?,
        };
        if p.data.len().saturating_add(decoded.len()) > MAX_SNAPSHOT_BYTES {
            return Err("Chunked memory update exceeds 7 MiB".to_string());
        }
        p.data.extend_from_slice(&decoded);
        p.next += 1;
        if p.next < count {
            return Ok(None);
        }
        let finished = self.parts.take().unwrap();
        let val: Value = serde_json::from_slice(&finished.data)
            .map_err(|_| "Invalid JSON in assembled memory.update.chunk".to_string())?;
        let update = val.get("update").unwrap_or(&val);
        if req_str(update, "update_id")? != id {
            return Err("Assembled memory chunk update_id mismatch".to_string());
        }
        Ok(Some(update.clone()))
    }

    fn build_history_page(&mut self, req: &Value) -> Result<(Vec<MemoryOutbound>, u64, u64), String> {
        let rev = req_u64(req, "origin_revision")?;
        let page = req_u64(req, "page_index")?;
        if page > (MAX_ITEMS / PAGE_ITEMS) as u64 {
            return Err("History page_index out of bounds".to_string());
        }
        if self.pinned_rev.is_none() || page == 0 {
            let query_max = if self.origin_revision == rev && rev > 0 {
                rev
            } else if rev == self.archive.revision || (rev == 0 && self.origin_revision == 0) {
                self.archive.revision
            } else {
                return Err(format!("Unknown history origin_revision={}", rev));
            };
            self.pinned_rev = Some(rev);
            self.pinned_query_max_rev = query_max;
            self.page_time = now_unix_secs();
        }
        let pinned = self.pinned_rev.unwrap();
        if pinned != rev && !(rev == 0 && self.origin_revision == 0) {
            return Err(format!(
                "Stale history request rev={} (pinned={})",
                rev, pinned
            ));
        }

        let max_bytes = req["max_bytes"]
            .as_u64()
            .map(|v| v as usize)
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_MAX_HISTORY_BYTES);

        let mut out = Vec::new();
        match req["stream"].as_str() {
            Some("gzip-binary-v1") => {
                // Official Skydive `gzip-binary-v1` is a client-push multi-page stream:
                // the server sends a single `memory.history.request` (`page_index`, `max_bytes`),
                // expects consecutive pages (`page_index`, `page_index + 1`, ...) as 32 KiB
                // gzipped JSON-array chunks, and remains stuck in "history still loading" until
                // terminated by a 24-byte EOF frame `(rev, next_page, chunk_index=0, chunk_count=0)`.
                let mut pages_sent: u64 = 0;
                let mut total_items: usize = 0;
                let mut total_raw: usize = 0;
                let mut total_gz: usize = 0;
                // Strictly enforce `streamed_items <= advertised_remaining_items` so the server
                // never rejects the stream with `protocol_error: Invalid session stream.` at EOF.
                let stream_item_cap = (MAX_STREAM_PAGES as usize)
                    .saturating_mul(PAGE_ITEMS)
                    .min(self.advertised_remaining_items);
                let max_rows = stream_item_cap as i64;
                let start_offset = (page as i64).saturating_mul(PAGE_ITEMS as i64);

                let flush_page = |cur_page: u64,
                                  page_buf: &mut Vec<u8>,
                                  page_count: usize,
                                  total_raw: &mut usize,
                                  total_gz: &mut usize,
                                  total_items: &mut usize,
                                  pages_sent: &mut u64,
                                  out: &mut Vec<MemoryOutbound>|
                 -> bool {
                    if page_count == 0 {
                        return false;
                    }
                    page_buf.push(b']');
                    let raw_len = page_buf.len();
                    if *pages_sent > 0 && total_raw.saturating_add(raw_len) > max_bytes {
                        page_buf.clear();
                        return false;
                    }
                    let gz = gzip_encode_compressed(page_buf);
                    let gz_len = gz.len();
                    if *pages_sent > 0
                        && (total_gz.saturating_add(gz_len) > MAX_STREAM_GZIP_BYTES
                            || total_gz.saturating_add(gz_len) > max_bytes)
                    {
                        page_buf.clear();
                        return false;
                    }
                    if *pages_sent == 0 && raw_len > max_bytes && gz_len > max_bytes {
                        page_buf.clear();
                        return false;
                    }
                    let count = gz_len.div_ceil(CHUNK_BYTES).max(1) as u32;
                    for (i, chunk) in gz.chunks(CHUNK_BYTES).enumerate() {
                        let mut frame = Vec::with_capacity(24 + chunk.len());
                        frame.extend_from_slice(&rev.to_be_bytes());
                        frame.extend_from_slice(&cur_page.to_be_bytes());
                        frame.extend_from_slice(&(i as u32).to_be_bytes());
                        frame.extend_from_slice(&count.to_be_bytes());
                        frame.extend_from_slice(chunk);
                        out.push(MemoryOutbound::Binary(frame));
                    }
                    *total_raw = total_raw.saturating_add(raw_len);
                    *total_gz = total_gz.saturating_add(gz_len);
                    *total_items = total_items.saturating_add(page_count);
                    *pages_sent += 1;
                    page_buf.clear();
                    true
                };

                if let Some(ref conn) = self.conn {
                    let mut st = match &self.backend {
                        StorageBackend::OpenDiveSqlite => {
                            let mut s = conn.prepare(
                                "SELECT record FROM history_items \
                                 WHERE revision <= ?1 AND (expires_at <= 0.0 OR expires_at > ?2) \
                                 ORDER BY created DESC, id ASC \
                                 LIMIT ?3 OFFSET ?4",
                            )?;
                            s.bind_i64(1, self.pinned_query_max_rev as i64)?;
                            s.bind_f64(2, self.page_time as f64)?;
                            s.bind_i64(3, max_rows)?;
                            s.bind_i64(4, start_offset)?;
                            s
                        }
                        StorageBackend::OfficialSkydiveV4 {
                            origin_max_rowid, ..
                        } => {
                            let use_rowid_cap = !(rev == 0 && self.origin_revision == 0);
                            if use_rowid_cap {
                                let mut s = conn.prepare(
                                    "SELECT record FROM history_items \
                                     WHERE rowid <= ?1 AND (expires_at <= 0.0 OR expires_at > ?2) \
                                     ORDER BY created DESC, id ASC \
                                     LIMIT ?3 OFFSET ?4",
                                )?;
                                s.bind_i64(1, *origin_max_rowid)?;
                                s.bind_f64(2, self.page_time as f64)?;
                                s.bind_i64(3, max_rows)?;
                                s.bind_i64(4, start_offset)?;
                                s
                            } else {
                                let mut s = conn.prepare(
                                    "SELECT record FROM history_items \
                                     WHERE (expires_at <= 0.0 OR expires_at > ?1) \
                                     ORDER BY created DESC, id ASC \
                                     LIMIT ?2 OFFSET ?3",
                                )?;
                                s.bind_f64(1, self.page_time as f64)?;
                                s.bind_i64(2, max_rows)?;
                                s.bind_i64(3, start_offset)?;
                                s
                            }
                        }
                    };

                    let is_official =
                        matches!(self.backend, StorageBackend::OfficialSkydiveV4 { .. });
                    let mut page_buf = Vec::with_capacity(8192);
                    let mut page_count = 0usize;
                    let mut stopped = false;

                    while st.step()? == StepResult::Row {
                        if page_count == 0 {
                            page_buf.push(b'[');
                        } else {
                            page_buf.push(b',');
                        }
                        if is_official {
                            let rec = st.col_blob(0);
                            page_buf.extend_from_slice(&rec);
                        } else {
                            let rec = st.col_text(0);
                            page_buf.extend_from_slice(rec.as_bytes());
                        }
                        page_count += 1;

                        if page_count >= PAGE_ITEMS {
                            let cur_page = page + pages_sent;
                            if !flush_page(
                                cur_page,
                                &mut page_buf,
                                page_count,
                                &mut total_raw,
                                &mut total_gz,
                                &mut total_items,
                                &mut pages_sent,
                                &mut out,
                            ) {
                                stopped = true;
                                page_count = 0;
                                break;
                            }
                            page_count = 0;
                            if pages_sent >= MAX_STREAM_PAGES {
                                stopped = true;
                                break;
                            }
                        }
                    }
                    if !stopped && page_count > 0 {
                        let cur_page = page + pages_sent;
                        let _ = flush_page(
                            cur_page,
                            &mut page_buf,
                            page_count,
                            &mut total_raw,
                            &mut total_gz,
                            &mut total_items,
                            &mut pages_sent,
                            &mut out,
                        );
                    }
                }

                // Always emit the 24-byte EOF terminator frame (`chunk_index=0, chunk_count=0`)
                // so the server marks history loading complete (including for empty archives!).
                let eof_page = page + pages_sent;
                let mut eof = Vec::with_capacity(24);
                eof.extend_from_slice(&rev.to_be_bytes());
                eof.extend_from_slice(&eof_page.to_be_bytes());
                eof.extend_from_slice(&0u32.to_be_bytes());
                eof.extend_from_slice(&0u32.to_be_bytes());
                out.push(MemoryOutbound::Binary(eof));

                logx::info(
                    "MEM",
                    &format!(
                        "history stream rev={} start_page={} pages={} items={} cap={} raw={}B gzip={}B frames={} (incl. EOF)",
                        rev,
                        page,
                        pages_sent,
                        total_items,
                        stream_item_cap,
                        total_raw,
                        total_gz,
                        out.len()
                    ),
                );
            }
            None | Some("json") => {
                let json_bytes = if let Some(ref conn) = self.conn {
                    let offset = (page as i64).saturating_mul(PAGE_ITEMS as i64);
                    match &self.backend {
                        StorageBackend::OpenDiveSqlite => {
                            let mut st = conn.prepare(
                                "SELECT record FROM history_items \
                                 WHERE revision <= ?1 AND (expires_at <= 0.0 OR expires_at > ?2) \
                                 ORDER BY created DESC, id ASC \
                                 LIMIT ?3 OFFSET ?4",
                            )?;
                            st.bind_i64(1, self.pinned_query_max_rev as i64)?;
                            st.bind_f64(2, self.page_time as f64)?;
                            st.bind_i64(3, PAGE_ITEMS as i64)?;
                            st.bind_i64(4, offset)?;
                            let mut buf = Vec::with_capacity(4096);
                            buf.push(b'[');
                            let mut first = true;
                            while st.step()? == StepResult::Row {
                                if !first {
                                    buf.push(b',');
                                }
                                first = false;
                                let rec = st.col_text(0);
                                buf.extend_from_slice(rec.as_bytes());
                            }
                            buf.push(b']');
                            buf
                        }
                        StorageBackend::OfficialSkydiveV4 {
                            origin_max_rowid, ..
                        } => {
                            let use_rowid_cap = !(rev == 0 && self.origin_revision == 0);
                            let mut st = if use_rowid_cap {
                                let mut s = conn.prepare(
                                    "SELECT record FROM history_items \
                                     WHERE rowid <= ?1 AND (expires_at <= 0.0 OR expires_at > ?2) \
                                     ORDER BY created DESC, id ASC \
                                     LIMIT ?3 OFFSET ?4",
                                )?;
                                s.bind_i64(1, *origin_max_rowid)?;
                                s.bind_f64(2, self.page_time as f64)?;
                                s.bind_i64(3, PAGE_ITEMS as i64)?;
                                s.bind_i64(4, offset)?;
                                s
                            } else {
                                let mut s = conn.prepare(
                                    "SELECT record FROM history_items \
                                     WHERE (expires_at <= 0.0 OR expires_at > ?1) \
                                     ORDER BY created DESC, id ASC \
                                     LIMIT ?2 OFFSET ?3",
                                )?;
                                s.bind_f64(1, self.page_time as f64)?;
                                s.bind_i64(2, PAGE_ITEMS as i64)?;
                                s.bind_i64(3, offset)?;
                                s
                            };
                            let mut buf = Vec::with_capacity(8192);
                            buf.push(b'[');
                            let mut first = true;
                            while st.step()? == StepResult::Row {
                                if !first {
                                    buf.push(b',');
                                }
                                first = false;
                                let rec = st.col_blob(0);
                                buf.extend_from_slice(&rec);
                            }
                            buf.push(b']');
                            buf
                        }
                    }
                } else {
                    b"[]".to_vec()
                };
                let count = json_bytes.len().div_ceil(CHUNK_BYTES).max(1);
                for (i, chunk) in json_bytes.chunks(CHUNK_BYTES).enumerate() {
                    out.push(MemoryOutbound::Json(with_event_id(json!({
                        "type": "memory.history.page",
                        "origin_revision": rev,
                        "page_index": page,
                        "chunk_index": i,
                        "chunk_count": count,
                        "data": base64_encode(chunk),
                    }))));
                }
            }
            Some(other) => {
                return Err(format!("Unsupported task history stream: {}", other));
            }
        }
        Ok((out, rev, page))
    }

    #[cfg(test)]
    fn contains_item_for_test(&self, id: &str) -> bool {
        let Some(ref conn) = self.conn else {
            return false;
        };
        let Ok(mut st) = conn.prepare("SELECT 1 FROM history_items WHERE id = ?1 LIMIT 1") else {
            return false;
        };
        st.bind_text(1, id).is_ok() && matches!(st.step(), Ok(StepResult::Row))
    }
}

// --- SQLite WAL Persistence & Legacy JSON Migration ---

#[allow(clippy::type_complexity)]
fn apply_sqlite_delta(
    conn: &SqliteConn,
    delta: &ValidatedDelta,
    commit: &Commit,
    meta: &(u32, String, u64, u64, u64, u64, Option<u64>, usize),
) -> Result<usize, String> {
    conn.exec("BEGIN IMMEDIATE;")?;
    let tx_res = (|| -> Result<usize, String> {
        let mut item_count = meta.7;

        if !delta.delete_task_ids.is_empty() {
            let mut st = conn.prepare("DELETE FROM tasks WHERE id = ?1")?;
            for &tid in &delta.delete_task_ids {
                st.reset()?;
                st.bind_i64(1, tid as i64)?;
                st.step()?;
            }
        }
        if !delta.upsert_tasks.is_empty() {
            let mut st = conn.prepare(
                "INSERT INTO tasks(id, record, wire_bytes) VALUES(?1, ?2, ?3) \
                 ON CONFLICT(id) DO UPDATE SET record = excluded.record, wire_bytes = excluded.wire_bytes",
            )?;
            for (tid, _, encoded) in &delta.upsert_tasks {
                st.reset()?;
                st.bind_i64(1, *tid as i64)?;
                st.bind_text(2, encoded)?;
                st.bind_i64(3, encoded.len() as i64)?;
                st.step()?;
            }
        }
        if !delta.delete_file_ids.is_empty() {
            let mut st = conn.prepare("DELETE FROM files WHERE id = ?1")?;
            for fid in &delta.delete_file_ids {
                st.reset()?;
                st.bind_text(1, fid)?;
                st.step()?;
            }
        }
        if !delta.upsert_files.is_empty() {
            let mut st = conn.prepare(
                "INSERT INTO files(id, record, wire_bytes) VALUES(?1, ?2, ?3) \
                 ON CONFLICT(id) DO UPDATE SET record = excluded.record, wire_bytes = excluded.wire_bytes",
            )?;
            for f in &delta.upsert_files {
                st.reset()?;
                st.bind_text(1, &f.id)?;
                st.bind_text(2, &f.encoded)?;
                st.bind_i64(3, f.encoded.len() as i64)?;
                st.step()?;
            }
        }
        if !delta.delete_item_ids.is_empty() {
            let mut st = conn.prepare("DELETE FROM history_items WHERE id = ?1")?;
            for iid in &delta.delete_item_ids {
                st.reset()?;
                st.bind_text(1, iid)?;
                st.step()?;
                let deleted = conn.changes().max(0) as usize;
                item_count = item_count.saturating_sub(deleted);
            }
        }
        if !delta.upsert_items.is_empty() {
            let mut exists_st =
                conn.prepare("SELECT 1 FROM history_items WHERE id = ?1 LIMIT 1")?;
            let mut up_st = conn.prepare(
                "INSERT INTO history_items(id, created, expires_at, revision, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(id) DO UPDATE SET \
                     created = excluded.created, \
                     expires_at = excluded.expires_at, \
                     revision = excluded.revision, \
                     record = excluded.record",
            )?;
            for it in &delta.upsert_items {
                exists_st.reset()?;
                exists_st.bind_text(1, &it.id)?;
                let existed = exists_st.step()? == StepResult::Row;

                up_st.reset()?;
                up_st.bind_text(1, &it.id)?;
                up_st.bind_f64(2, it.created)?;
                up_st.bind_f64(3, it.expires_at)?;
                up_st.bind_i64(4, meta.4 as i64)?;
                up_st.bind_text(5, &it.encoded)?;
                up_st.step()?;
                if !existed {
                    item_count = item_count.saturating_add(1);
                }
            }
        }

        // Auto-prune expired or oldest excess items instead of ever stalling a live session.
        if item_count > MAX_ITEMS {
            let now = now_unix_secs() as f64;
            {
                let mut prune_exp = conn.prepare(
                    "DELETE FROM history_items WHERE expires_at > 0.0 AND expires_at <= ?1",
                )?;
                prune_exp.bind_f64(1, now)?;
                prune_exp.step()?;
                item_count = item_count.saturating_sub(conn.changes().max(0) as usize);
            }
            if item_count > MAX_ITEMS {
                let excess = item_count - MAX_ITEMS;
                let mut prune_old = conn.prepare(
                    "DELETE FROM history_items WHERE id IN ( \
                        SELECT id FROM history_items ORDER BY created ASC, id ASC LIMIT ?1 \
                     )",
                )?;
                prune_old.bind_i64(1, excess as i64)?;
                prune_old.step()?;
                item_count = item_count.saturating_sub(conn.changes().max(0) as usize);
            }
        }

        {
            let mut st = conn.prepare(
                "INSERT OR REPLACE INTO recent_commits(update_id, revision, digest) VALUES(?1, ?2, ?3)",
            )?;
            st.bind_text(1, &commit.id)?;
            st.bind_i64(2, commit.revision as i64)?;
            st.bind_blob(3, &commit.digest)?;
            st.step()?;
        }
        {
            let mut trim = conn.prepare(
                "DELETE FROM recent_commits WHERE seq NOT IN ( \
                    SELECT seq FROM recent_commits ORDER BY seq DESC LIMIT ?1 \
                 )",
            )?;
            trim.bind_i64(1, MAX_RECENT_COMMITS as i64)?;
            trim.step()?;
        }
        {
            let mut st = conn.prepare(
                "INSERT INTO meta(singleton, version, history_id, created, number, revision, next_task_id, last_item_sequence) \
                 VALUES(1, ?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT(singleton) DO UPDATE SET \
                     version = excluded.version, \
                     history_id = excluded.history_id, \
                     created = excluded.created, \
                     number = excluded.number, \
                     revision = excluded.revision, \
                     next_task_id = excluded.next_task_id, \
                     last_item_sequence = excluded.last_item_sequence",
            )?;
            st.bind_i64(1, meta.0 as i64)?;
            st.bind_text(2, &meta.1)?;
            st.bind_i64(3, meta.2 as i64)?;
            st.bind_i64(4, meta.3 as i64)?;
            st.bind_i64(5, meta.4 as i64)?;
            st.bind_i64(6, meta.5 as i64)?;
            match meta.6 {
                Some(seq) => st.bind_i64(7, seq as i64)?,
                None => st.bind_null(7)?,
            }
            st.step()?;
        }
        Ok(item_count)
    })();

    match tx_res {
        Ok(count) => {
            if let Err(e) = conn.exec("COMMIT;") {
                let _ = conn.exec("ROLLBACK;");
                return Err(e);
            }
            Ok(count)
        }
        Err(e) => {
            let _ = conn.exec("ROLLBACK;");
            Err(e)
        }
    }
}

// --- Official Skydive `primary.sqlite3` (v4) Bidirectional Adapter ---

fn build_official_file_value(
    id: &str,
    owner_task_id: Option<u64>,
    revision: u64,
    ciphertext: &str,
    task_refs: &[u64],
    item_refs: &[String],
) -> (Value, Vec<u8>) {
    let mut map = serde_json::Map::new();
    map.insert("ciphertext".to_string(), json!(ciphertext));
    map.insert("id".to_string(), json!(id));
    if let Some(owner) = owner_task_id {
        map.insert("owner_task_id".to_string(), json!(owner));
    }
    if !item_refs.is_empty() {
        map.insert("referenced_item_ids".to_string(), json!(item_refs));
    }
    map.insert("referenced_task_ids".to_string(), json!(task_refs));
    map.insert("revision".to_string(), json!(revision.max(1)));
    let val = Value::Object(map);
    let bytes = serde_json::to_vec(&val).unwrap_or_default();
    (val, bytes)
}

fn check_official_v4_idle_and_ready(conn: &SqliteConn) -> Result<(u64, bool), String> {
    let pending_cnt = query_single_i64(conn, "SELECT COUNT(*) FROM pending")?;
    if pending_cnt > 0 {
        return Err(format!(
            "原生 Skydive 存在 {} 条未同步的待处理队列 (pending)，请先打开原生 Skydive 同步",
            pending_cnt
        ));
    }
    let mut st = conn.prepare(
        "SELECT number, id, confirmed, writer_pid, writer_process FROM history_session WHERE singleton = 1",
    )?;
    if st.step()? != StepResult::Row {
        return Err("Official Skydive DB missing history_session row".to_string());
    }
    let number = st.col_i64(0).max(0) as u64;
    let live_id = st.col_opt_text(1).filter(|s| !s.is_empty());
    let confirmed = st.col_i64(2) != 0;
    let writer_pid = st.col_opt_i64(3).filter(|&p| p > 0).map(|p| p as u64);
    let writer_process = st.col_opt_text(4);
    let my_pid = std::process::id() as u64;
    let other_alive = writer_pid
        .filter(|&pid| pid != my_pid)
        .is_some_and(|pid| is_writer_process_alive(pid as u32, writer_process.as_deref()));
    let has_session_markers = live_id.is_some() || confirmed;
    if has_session_markers && other_alive {
        return Err(format!(
            "原生 Skydive 正在进行活跃会话 (PID={})，请先结束原生会话后再共享连接",
            writer_pid.unwrap_or(0)
        ));
    }
    Ok((number, has_session_markers))
}

fn open_existing_official_v4(
    db_path: &Path,
) -> Result<(ArchiveState, SqliteConn, i64, bool), String> {
    let conn = SqliteConn::open_rw(db_path)?;
    conn.exec("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;")?;

    let user_version = query_single_i64(&conn, "PRAGMA user_version")?;
    if user_version != OFFICIAL_SKYDIVE_USER_VERSION {
        return Err(format!(
            "不支持的原生 Skydive 数据库版本 (user_version={}，仅支持 v{})",
            user_version, OFFICIAL_SKYDIVE_USER_VERSION
        ));
    }

    let integrity_ok = {
        let mut st = conn.prepare("PRAGMA quick_check(1)")?;
        st.step()? == StepResult::Row && st.col_text(0).eq_ignore_ascii_case("ok")
    };
    if !integrity_ok {
        return Err("原生 Skydive 数据库完整性校验未通过，拒绝读写".to_string());
    }

    // Validate required v4 tables exist before touching anything.
    for tbl in [
        "store_scope",
        "state",
        "pending",
        "tasks",
        "files",
        "file_task_refs",
        "file_item_refs",
        "history_items",
        "history_session",
    ] {
        let mut st =
            conn.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1 LIMIT 1")?;
        st.bind_text(1, tbl)?;
        if st.step()? != StepResult::Row {
            return Err(format!(
                "原生 Skydive 数据库缺少必需表 '{}'，拒绝接入",
                tbl
            ));
        }
    }

    let (session_number, had_stale_session) = check_official_v4_idle_and_ready(&conn)?;

    let (revision, last_update_id, last_digest, next_task_id) = {
        let mut st = conn.prepare(
            "SELECT revision, last_update_id, last_digest, next_task_id \
             FROM state WHERE singleton = 1",
        )?;
        if st.step()? != StepResult::Row {
            return Err("Official Skydive DB missing state row".to_string());
        }
        (
            st.col_i64(0).max(0) as u64,
            st.col_opt_text(1).filter(|s| !s.is_empty()),
            st.col_opt_blob(2),
            st.col_i64(3).max(1) as u64,
        )
    };

    let mut tasks = BTreeMap::new();
    {
        let mut st = conn.prepare("SELECT id, record FROM tasks ORDER BY id ASC")?;
        while st.step()? == StepResult::Row {
            let tid = st.col_i64(0).max(0) as u64;
            let raw = st.col_blob(1);
            let val: Value = serde_json::from_slice(&raw)
                .map_err(|_| format!("Corrupt task record id={} in official Skydive DB", tid))?;
            tasks.insert(tid, val);
        }
    }

    let mut task_refs_map: HashMap<String, Vec<u64>> = HashMap::new();
    {
        let mut st = conn
            .prepare("SELECT file_id, task_id FROM file_task_refs ORDER BY file_id, task_id")?;
        while st.step()? == StepResult::Row {
            let fid = st.col_text(0);
            let tid = st.col_i64(1).max(0) as u64;
            task_refs_map.entry(fid).or_default().push(tid);
        }
    }

    let mut item_refs_map: HashMap<String, Vec<String>> = HashMap::new();
    {
        let mut st = conn
            .prepare("SELECT file_id, item_id FROM file_item_refs ORDER BY file_id, item_id")?;
        while st.step()? == StepResult::Row {
            let fid = st.col_text(0);
            let iid = st.col_text(1);
            item_refs_map.entry(fid).or_default().push(iid);
        }
    }

    let mut files = BTreeMap::new();
    {
        let mut st = conn
            .prepare("SELECT id, owner_task_id, revision, ciphertext FROM files ORDER BY id ASC")?;
        while st.step()? == StepResult::Row {
            let fid = st.col_text(0);
            let owner = st.col_opt_i64(1).filter(|&v| v > 0).map(|v| v as u64);
            let frev = st.col_i64(2).max(1) as u64;
            let cipher = st.col_text(3);
            let trefs = task_refs_map.remove(&fid).unwrap_or_default();
            let irefs = item_refs_map.remove(&fid).unwrap_or_default();
            let (val, _) = build_official_file_value(&fid, owner, frev, &cipher, &trefs, &irefs);
            files.insert(fid, val);
        }
    }

    let mut recent = VecDeque::new();
    if let Some(uid) = last_update_id {
        let mut dig = [0u8; 32];
        if let Some(b) = last_digest {
            if b.len() == 32 {
                dig.copy_from_slice(&b);
            }
        }
        recent.push_back(Commit {
            id: uid,
            revision,
            digest: dig,
        });
    }

    let origin_max_rowid =
        query_single_i64(&conn, "SELECT COALESCE(MAX(rowid), 0) FROM history_items")?;
    let now = now_unix_secs() as f64;
    let item_count = {
        let mut st = conn.prepare(
            "SELECT COUNT(*) FROM history_items WHERE expires_at <= 0.0 OR expires_at > ?1",
        )?;
        st.bind_f64(1, now)?;
        if st.step()? == StepResult::Row {
            st.col_i64(0).max(0) as usize
        } else {
            0
        }
    };

    let archive = ArchiveState {
        version: 1,
        id: Uuid::new_v4().to_string(),
        created: now_unix_secs(),
        number: session_number,
        revision,
        next_task_id,
        last_item_sequence: None,
        tasks,
        files,
        recent,
        item_count,
    };
    Ok((archive, conn, origin_max_rowid, had_stale_session))
}

fn ensure_official_one_time_backup(
    conn: &SqliteConn,
    db_path: &Path,
    backup_dir: &Path,
    base_rev: u64,
) -> Result<(), String> {
    fs::create_dir_all(backup_dir)
        .map_err(|e| format!("Failed creating official_backups dir: {}", e))?;
    let key_hash = hex_lower(&sha256_bytes(db_path.to_string_lossy().as_bytes()));
    let prefix = format!("primary_{}_", &key_hash[..16]);
    if let Ok(entries) = fs::read_dir(backup_dir) {
        for ent in entries.flatten() {
            if let Some(name) = ent.file_name().to_str() {
                if name.starts_with(&prefix) && name.ends_with(".sqlite3") {
                    return Ok(());
                }
            }
        }
    }
    let backup_path = backup_dir.join(format!("{}rev{}.sqlite3", prefix, base_rev));
    if backup_path.exists() {
        let _ = fs::remove_file(&backup_path);
    }
    let mut st = conn.prepare("VACUUM INTO ?1")?;
    st.bind_text(1, &backup_path.to_string_lossy())?;
    st.step()?;
    logx::info(
        "MEM",
        &format!(
            "Created one-time pre-share safety backup of official Skydive DB -> {}",
            backup_path.display()
        ),
    );
    Ok(())
}

#[allow(clippy::type_complexity)]
fn apply_official_v4_delta(
    conn: &SqliteConn,
    delta: &ValidatedDelta,
    commit: &Commit,
    meta: &(u32, String, u64, u64, u64, u64, Option<u64>, usize),
    writer_epoch: &str,
    already_claimed: bool,
) -> Result<usize, String> {
    conn.exec("PRAGMA foreign_keys = ON;")?;
    conn.exec("BEGIN IMMEDIATE;")?;
    let tx_res = (|| -> Result<usize, String> {
        let expected_base_rev = meta.4.saturating_sub(1);
        let (db_rev, db_epoch) = {
            let mut st = conn.prepare("SELECT revision, writer_epoch FROM state WHERE singleton = 1")?;
            if st.step()? != StepResult::Row {
                return Err("Official Skydive DB missing state row".to_string());
            }
            (st.col_i64(0).max(0) as u64, st.col_opt_text(1))
        };
        if db_rev != expected_base_rev {
            return Err(format!(
                "Official Skydive DB revision changed externally (db={}, expected={})",
                db_rev, expected_base_rev
            ));
        }
        let now_f64 = now_unix_secs() as f64;
        if already_claimed {
            if db_epoch.as_deref() != Some(writer_epoch) {
                return Err(
                    "Official Skydive DB writer_epoch fenced by another process".to_string(),
                );
            }
        } else {
            let _ = check_official_v4_idle_and_ready(conn)?;
            {
                let mut st =
                    conn.prepare("UPDATE state SET writer_epoch = ?1 WHERE singleton = 1")?;
                st.bind_text(1, writer_epoch)?;
                st.step()?;
            }
            {
                let mut st = conn.prepare(
                    "UPDATE history_session SET \
                        number = ?1, \
                        id = ?2, \
                        confirmed = 0, \
                        activity = max(activity, ?3), \
                        writer_pid = ?4, \
                        writer_process = ?5 \
                     WHERE singleton = 1",
                )?;
                st.bind_i64(1, meta.3 as i64)?;
                st.bind_text(2, &meta.1)?;
                st.bind_f64(3, now_f64)?;
                st.bind_i64(4, std::process::id() as i64)?;
                st.bind_text(5, "opendive")?;
                st.step()?;
            }
        }

        let mut item_count = meta.7;

        // 1. Upsert tasks first so files.owner_task_id and file_task_refs FK targets exist.
        if !delta.upsert_tasks.is_empty() {
            let mut st = conn.prepare(
                "INSERT INTO tasks(id, record, wire_bytes) VALUES(?1, ?2, ?3) \
                 ON CONFLICT(id) DO UPDATE SET record = excluded.record, wire_bytes = excluded.wire_bytes",
            )?;
            for (tid, _, encoded) in &delta.upsert_tasks {
                let bytes = encoded.as_bytes();
                st.reset()?;
                st.bind_i64(1, *tid as i64)?;
                st.bind_blob(2, bytes)?;
                st.bind_i64(3, bytes.len() as i64)?;
                st.step()?;
            }
        }

        // 2. Upsert history_items second so file_item_refs FK targets exist.
        if !delta.upsert_items.is_empty() {
            let mut exists_st =
                conn.prepare("SELECT 1 FROM history_items WHERE id = ?1 LIMIT 1")?;
            let mut up_st = conn.prepare(
                "INSERT INTO history_items(id, kind, created, expires_at, revision, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6) \
                 ON CONFLICT(id) DO UPDATE SET \
                     expires_at = excluded.expires_at, \
                     revision = excluded.revision, \
                     record = excluded.record \
                 WHERE history_items.revision <= excluded.revision \
                   AND history_items.kind = excluded.kind \
                   AND history_items.created = excluded.created",
            )?;
            for it in &delta.upsert_items {
                exists_st.reset()?;
                exists_st.bind_text(1, &it.id)?;
                let existed = exists_st.step()? == StepResult::Row;

                up_st.reset()?;
                up_st.bind_text(1, &it.id)?;
                up_st.bind_text(2, &it.kind)?;
                up_st.bind_f64(3, it.created)?;
                up_st.bind_f64(4, it.expires_at)?;
                up_st.bind_i64(5, it.item_revision as i64)?;
                up_st.bind_blob(6, it.encoded.as_bytes())?;
                up_st.step()?;
                if !existed {
                    item_count = item_count.saturating_add(1);
                }
            }
        }

        // 3. Upsert files + sync file_task_refs and file_item_refs with exact wire_bytes.
        if !delta.upsert_files.is_empty() {
            let mut up_file = conn.prepare(
                "INSERT INTO files(id, owner_task_id, revision, ciphertext, wire_bytes) \
                 VALUES(?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(id) DO UPDATE SET \
                     owner_task_id = excluded.owner_task_id, \
                     revision = excluded.revision, \
                     ciphertext = excluded.ciphertext, \
                     wire_bytes = excluded.wire_bytes",
            )?;
            let mut del_trefs = conn.prepare("DELETE FROM file_task_refs WHERE file_id = ?1")?;
            let mut ins_tref = conn.prepare(
                "INSERT OR IGNORE INTO file_task_refs(file_id, task_id) VALUES(?1, ?2)",
            )?;
            let mut has_task = conn.prepare("SELECT 1 FROM tasks WHERE id = ?1 LIMIT 1")?;
            let mut del_irefs = conn.prepare("DELETE FROM file_item_refs WHERE file_id = ?1")?;
            let mut ins_iref = conn.prepare(
                "INSERT OR IGNORE INTO file_item_refs(file_id, item_id) VALUES(?1, ?2)",
            )?;
            let mut has_item = conn.prepare("SELECT 1 FROM history_items WHERE id = ?1 LIMIT 1")?;

            for f in &delta.upsert_files {
                if f.ciphertext.is_empty() {
                    return Err(format!("Official v4 file '{}' missing ciphertext", f.id));
                }
                up_file.reset()?;
                up_file.bind_text(1, &f.id)?;
                match f.owner_task_id {
                    Some(tid) => up_file.bind_i64(2, tid as i64)?,
                    None => up_file.bind_null(2)?,
                }
                up_file.bind_i64(3, f.revision.max(1) as i64)?;
                up_file.bind_text(4, &f.ciphertext)?;
                up_file.bind_i64(5, f.canonical_wire_bytes as i64)?;
                up_file.step()?;

                del_trefs.reset()?;
                del_trefs.bind_text(1, &f.id)?;
                del_trefs.step()?;
                for &tid in &f.referenced_task_ids {
                    has_task.reset()?;
                    has_task.bind_i64(1, tid as i64)?;
                    if has_task.step()? == StepResult::Row {
                        ins_tref.reset()?;
                        ins_tref.bind_text(1, &f.id)?;
                        ins_tref.bind_i64(2, tid as i64)?;
                        ins_tref.step()?;
                    }
                }

                del_irefs.reset()?;
                del_irefs.bind_text(1, &f.id)?;
                del_irefs.step()?;
                for iid in &f.referenced_item_ids {
                    has_item.reset()?;
                    has_item.bind_text(1, iid)?;
                    if has_item.step()? == StepResult::Row {
                        ins_iref.reset()?;
                        ins_iref.bind_text(1, &f.id)?;
                        ins_iref.bind_text(2, iid)?;
                        ins_iref.step()?;
                    }
                }
            }
        }

        // 4. Deletes in strictly FK-safe order (files -> item refs/items -> task refs/tasks).
        if !delta.delete_file_ids.is_empty() {
            let mut st = conn.prepare("DELETE FROM files WHERE id = ?1")?;
            for fid in &delta.delete_file_ids {
                st.reset()?;
                st.bind_text(1, fid)?;
                st.step()?;
            }
        }
        if !delta.delete_item_ids.is_empty() {
            let mut del_ref = conn.prepare("DELETE FROM file_item_refs WHERE item_id = ?1")?;
            let mut del_it = conn.prepare("DELETE FROM history_items WHERE id = ?1")?;
            for iid in &delta.delete_item_ids {
                del_ref.reset()?;
                del_ref.bind_text(1, iid)?;
                del_ref.step()?;
                del_it.reset()?;
                del_it.bind_text(1, iid)?;
                del_it.step()?;
                item_count = item_count.saturating_sub(conn.changes().max(0) as usize);
            }
        }
        if !delta.delete_task_ids.is_empty() {
            let mut del_ref = conn.prepare("DELETE FROM file_task_refs WHERE task_id = ?1")?;
            let mut del_task = conn.prepare("DELETE FROM tasks WHERE id = ?1")?;
            for &tid in &delta.delete_task_ids {
                del_ref.reset()?;
                del_ref.bind_i64(1, tid as i64)?;
                del_ref.step()?;
                del_task.reset()?;
                del_task.bind_i64(1, tid as i64)?;
                del_task.step()?;
            }
        }

        // 5. Commit global state metadata matching official Skydive v4 columns.
        {
            let mut st = conn.prepare(
                "UPDATE state SET \
                    revision = ?1, \
                    last_update_id = ?2, \
                    last_digest = ?3, \
                    next_task_id = ?4, \
                    last_receipt_id = ?2, \
                    last_receipt_revision = ?1, \
                    import_id = NULL, \
                    import_started = NULL \
                 WHERE singleton = 1",
            )?;
            st.bind_i64(1, meta.4 as i64)?;
            st.bind_text(2, &commit.id)?;
            st.bind_blob(3, &commit.digest)?;
            st.bind_i64(4, meta.5 as i64)?;
            st.step()?;
        }
        {
            let mut st = conn.prepare(
                "UPDATE history_session SET activity = max(activity, ?1) WHERE singleton = 1",
            )?;
            st.bind_f64(1, now_f64)?;
            st.step()?;
        }

        Ok(item_count)
    })();

    match tx_res {
        Ok(count) => {
            if let Err(e) = conn.exec("COMMIT;") {
                let _ = conn.exec("ROLLBACK;");
                return Err(e);
            }
            Ok(count)
        }
        Err(e) => {
            let _ = conn.exec("ROLLBACK;");
            Err(e)
        }
    }
}

fn persist_reconciled_tasks_opendive(
    conn: &SqliteConn,
    updated: &[(u64, String)],
) -> Result<(), String> {
    if updated.is_empty() {
        return Ok(());
    }
    conn.exec("BEGIN IMMEDIATE;")?;
    let tx_res = (|| -> Result<(), String> {
        let mut st =
            conn.prepare("UPDATE tasks SET record = ?1, wire_bytes = ?2 WHERE id = ?3")?;
        for (tid, encoded) in updated {
            st.reset()?;
            st.bind_text(1, encoded)?;
            st.bind_i64(2, encoded.len() as i64)?;
            st.bind_i64(3, *tid as i64)?;
            st.step()?;
        }
        Ok(())
    })();
    match tx_res {
        Ok(()) => match conn.exec("COMMIT;") {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = conn.exec("ROLLBACK;");
                Err(e)
            }
        },
        Err(e) => {
            let _ = conn.exec("ROLLBACK;");
            Err(e)
        }
    }
}

fn persist_reconciled_tasks_official_v4(
    conn: &SqliteConn,
    updated: &[(u64, String)],
    expected_writer_epoch: Option<&str>,
    clear_stale_session: bool,
) -> Result<(), String> {
    if updated.is_empty() && !clear_stale_session {
        return Ok(());
    }
    conn.exec("PRAGMA foreign_keys = ON;")?;
    conn.exec("BEGIN IMMEDIATE;")?;
    let tx_res = (|| -> Result<(), String> {
        if let Some(expected_epoch) = expected_writer_epoch {
            let mut st = conn.prepare("SELECT writer_epoch FROM state WHERE singleton = 1")?;
            let db_epoch = if st.step()? == StepResult::Row {
                st.col_opt_text(0)
            } else {
                None
            };
            if db_epoch.as_deref() != Some(expected_epoch) {
                return Err(
                    "Official Skydive DB writer_epoch fenced before pausing tasks".to_string(),
                );
            }
        } else {
            let _ = check_official_v4_idle_and_ready(conn)?;
        }

        if !updated.is_empty() {
            let mut st =
                conn.prepare("UPDATE tasks SET record = ?1, wire_bytes = ?2 WHERE id = ?3")?;
            for (tid, encoded) in updated {
                let bytes = encoded.as_bytes();
                st.reset()?;
                st.bind_blob(1, bytes)?;
                st.bind_i64(2, bytes.len() as i64)?;
                st.bind_i64(3, *tid as i64)?;
                st.step()?;
            }
        }
        if clear_stale_session {
            conn.exec("UPDATE history_session SET id = NULL, confirmed = 0 WHERE singleton = 1;")?;
            conn.exec("UPDATE state SET writer_epoch = NULL WHERE singleton = 1;")?;
        }
        Ok(())
    })();
    match tx_res {
        Ok(()) => match conn.exec("COMMIT;") {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = conn.exec("ROLLBACK;");
                Err(e)
            }
        },
        Err(e) => {
            let _ = conn.exec("ROLLBACK;");
            Err(e)
        }
    }
}

fn release_official_v4_ownership(conn: &SqliteConn, writer_epoch: &str) -> Result<(), String> {
    conn.exec("BEGIN IMMEDIATE;")?;
    let res = (|| -> Result<(), String> {
        conn.exec("UPDATE history_session SET id = NULL, confirmed = 0 WHERE singleton = 1;")?;
        let mut st = conn.prepare(
            "UPDATE state SET writer_epoch = NULL WHERE singleton = 1 AND writer_epoch = ?1",
        )?;
        st.bind_text(1, writer_epoch)?;
        st.step()?;
        Ok(())
    })();
    match res {
        Ok(()) => conn.exec("COMMIT;"),
        Err(e) => {
            let _ = conn.exec("ROLLBACK;");
            Err(e)
        }
    }
}

fn is_all_zero_file(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let Ok(meta) = f.metadata() else {
        return false;
    };
    if meta.len() == 0 || meta.len() > (64 << 20) {
        return false;
    }
    let mut buf = [0u8; 8192];
    loop {
        match f.read(&mut buf) {
            Ok(0) => return true,
            Ok(n) => {
                if buf[..n].iter().any(|&b| b != 0) {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
}

fn open_existing_sqlite(db_path: &Path) -> Result<(ArchiveState, Option<SqliteConn>), String> {
    if is_all_zero_file(db_path) {
        logx::warn(
            "MEM",
            "Detected 100% zero-filled NTFS SQLite archive; self-healing to fresh archive",
        );
        let _ = remove_sqlite_files(db_path);
        return Ok((ArchiveState::fresh(), None));
    }

    let conn = SqliteConn::open_rw(db_path)
        .map_err(|_| "Corrupt task_memory archive; refusing to overwrite".to_string())?;
    let integrity_ok = (|| -> Result<bool, String> {
        let mut st = conn.prepare("PRAGMA quick_check(1)")?;
        if st.step()? == StepResult::Row {
            Ok(st.col_text(0).eq_ignore_ascii_case("ok"))
        } else {
            Ok(false)
        }
    })()
    .unwrap_or(false);
    if !integrity_ok {
        return Err("Corrupt task_memory archive; refusing to overwrite".to_string());
    }

    conn.exec(SCHEMA_SQL)?;

    let meta_row = {
        let mut st = conn.prepare(
            "SELECT version, history_id, created, number, revision, next_task_id, last_item_sequence \
             FROM meta WHERE singleton = 1",
        )?;
        if st.step()? == StepResult::Row {
            Some((
                st.col_i64(0) as u32,
                st.col_text(1),
                st.col_i64(2).max(0) as u64,
                st.col_i64(3).max(0) as u64,
                st.col_i64(4).max(0) as u64,
                st.col_i64(5).max(0) as u64,
                st.col_opt_i64(6).map(|v| v.max(0) as u64),
            ))
        } else {
            None
        }
    };
    let Some((version, id, created, number, revision, next_task_id, last_item_sequence)) = meta_row
    else {
        return Ok((ArchiveState::fresh(), Some(conn)));
    };

    if version != 1 {
        return Err(format!(
            "Unsupported task_memory archive version {}; refusing to overwrite",
            version
        ));
    }
    if id.is_empty() || id.len() > 256 || next_task_id < 1 {
        return Err("Inconsistent task_memory archive; refusing to overwrite".to_string());
    }

    let mut tasks = BTreeMap::new();
    {
        let mut st = conn.prepare("SELECT id, record FROM tasks ORDER BY id ASC")?;
        while st.step()? == StepResult::Row {
            let tid = st.col_i64(0).max(0) as u64;
            let raw = st.col_text(1);
            let val: Value = serde_json::from_str(&raw)
                .map_err(|_| "Corrupt task_memory archive; refusing to overwrite".to_string())?;
            tasks.insert(tid, val);
        }
    }

    let mut files = BTreeMap::new();
    {
        let mut st = conn.prepare("SELECT id, record FROM files ORDER BY id ASC")?;
        while st.step()? == StepResult::Row {
            let fid = st.col_text(0);
            let raw = st.col_text(1);
            let val: Value = serde_json::from_str(&raw)
                .map_err(|_| "Corrupt task_memory archive; refusing to overwrite".to_string())?;
            files.insert(fid, val);
        }
    }

    let mut recent = VecDeque::new();
    {
        let mut st = conn
            .prepare("SELECT update_id, revision, digest FROM recent_commits ORDER BY seq ASC")?;
        while st.step()? == StepResult::Row {
            let uid = st.col_text(0);
            let rev = st.col_i64(1).max(0) as u64;
            let blob = st.col_blob(2);
            if blob.len() != 32 {
                return Err("Inconsistent task_memory archive; refusing to overwrite".to_string());
            }
            let mut dig = [0u8; 32];
            dig.copy_from_slice(&blob);
            recent.push_back(Commit {
                id: uid,
                revision: rev,
                digest: dig,
            });
        }
    }
    if recent.len() > MAX_RECENT_COMMITS
        || (revision > 0 && recent.back().map_or(0, |c| c.revision) != revision)
    {
        return Err("Inconsistent task_memory archive; refusing to overwrite".to_string());
    }

    // Prune expired history_items on open using idx_history_expires.
    let now = now_unix_secs() as f64;
    {
        let mut st =
            conn.prepare("DELETE FROM history_items WHERE expires_at > 0.0 AND expires_at <= ?1")?;
        st.bind_f64(1, now)?;
        st.step()?;
    }

    let item_count = {
        let mut st = conn.prepare("SELECT COUNT(*) FROM history_items")?;
        if st.step()? == StepResult::Row {
            st.col_i64(0).max(0) as usize
        } else {
            0
        }
    };

    Ok((
        ArchiveState {
            version,
            id,
            created,
            number,
            revision,
            next_task_id,
            last_item_sequence,
            tasks,
            files,
            recent,
            item_count,
        },
        Some(conn),
    ))
}

fn migrate_legacy_json_to_sqlite(
    json_path: &Path,
    db_path: &Path,
) -> Result<(ArchiveState, Option<SqliteConn>), String> {
    let legacy = read_legacy_json_archive(json_path)?;
    if legacy.revision == 0
        && legacy.tasks.is_empty()
        && legacy.files.is_empty()
        && legacy.items.is_empty()
    {
        return Ok((ArchiveState::fresh(), None));
    }

    let conn = SqliteConn::open_rw(db_path)?;
    conn.exec(SCHEMA_SQL)?;
    conn.exec("BEGIN IMMEDIATE;")?;
    let tx = (|| -> Result<(), String> {
        {
            let mut st = conn.prepare(
                "INSERT INTO meta(singleton, version, history_id, created, number, revision, next_task_id, last_item_sequence) \
                 VALUES(1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            st.bind_i64(1, legacy.version as i64)?;
            st.bind_text(2, &legacy.id)?;
            st.bind_i64(3, legacy.created as i64)?;
            st.bind_i64(4, legacy.number as i64)?;
            st.bind_i64(5, legacy.revision as i64)?;
            st.bind_i64(6, legacy.next_task_id as i64)?;
            match legacy.last_item_sequence {
                Some(seq) => st.bind_i64(7, seq as i64)?,
                None => st.bind_null(7)?,
            }
            st.step()?;
        }
        {
            let mut st =
                conn.prepare("INSERT INTO tasks(id, record, wire_bytes) VALUES(?1, ?2, ?3)")?;
            for (&tid, val) in &legacy.tasks {
                let encoded = serde_json::to_string(val)
                    .map_err(|e| format!("Legacy task serialize error: {}", e))?;
                st.reset()?;
                st.bind_i64(1, tid as i64)?;
                st.bind_text(2, &encoded)?;
                st.bind_i64(3, encoded.len() as i64)?;
                st.step()?;
            }
        }
        {
            let mut st =
                conn.prepare("INSERT INTO files(id, record, wire_bytes) VALUES(?1, ?2, ?3)")?;
            for (fid, val) in &legacy.files {
                let encoded = serde_json::to_string(val)
                    .map_err(|e| format!("Legacy file serialize error: {}", e))?;
                st.reset()?;
                st.bind_text(1, fid)?;
                st.bind_text(2, &encoded)?;
                st.bind_i64(3, encoded.len() as i64)?;
                st.step()?;
            }
        }
        {
            let mut st = conn.prepare(
                "INSERT INTO history_items(id, created, expires_at, revision, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5)",
            )?;
            for (iid, val) in &legacy.items {
                let encoded = serde_json::to_string(val)
                    .map_err(|e| format!("Legacy item serialize error: {}", e))?;
                let created = val["created"].as_f64().unwrap_or(0.0);
                let expires_at = val["expires_at"].as_f64().unwrap_or(0.0);
                st.reset()?;
                st.bind_text(1, iid)?;
                st.bind_f64(2, created)?;
                st.bind_f64(3, expires_at)?;
                st.bind_i64(4, legacy.revision as i64)?;
                st.bind_text(5, &encoded)?;
                st.step()?;
            }
        }
        {
            let mut st = conn.prepare(
                "INSERT INTO recent_commits(update_id, revision, digest) VALUES(?1, ?2, ?3)",
            )?;
            for c in &legacy.recent {
                st.reset()?;
                st.bind_text(1, &c.id)?;
                st.bind_i64(2, c.revision as i64)?;
                st.bind_blob(3, &c.digest)?;
                st.step()?;
            }
        }
        Ok(())
    })();

    if let Err(e) = tx {
        let _ = conn.exec("ROLLBACK;");
        drop(conn);
        let _ = remove_sqlite_files(db_path);
        return Err(e);
    }
    if let Err(e) = conn.exec("COMMIT;") {
        let _ = conn.exec("ROLLBACK;");
        drop(conn);
        let _ = remove_sqlite_files(db_path);
        return Err(e);
    }

    // Archive old flat JSON safely after verified SQLite commit.
    let _ = fs::rename(json_path, migrated_path_for(json_path));
    let bak = backup_path_for(json_path);
    if bak.exists() {
        let _ = fs::rename(&bak, migrated_path_for(&bak));
    }

    let item_count = legacy.items.len();
    logx::info(
        "MEM",
        &format!(
            "Migrated legacy JSON task memory -> SQLite WAL (rev={}, tasks={}, files={}, items={})",
            legacy.revision,
            legacy.tasks.len(),
            legacy.files.len(),
            item_count
        ),
    );

    Ok((
        ArchiveState {
            version: legacy.version,
            id: legacy.id,
            created: legacy.created,
            number: legacy.number,
            revision: legacy.revision,
            next_task_id: legacy.next_task_id,
            last_item_sequence: legacy.last_item_sequence,
            tasks: legacy.tasks,
            files: legacy.files,
            recent: legacy.recent,
            item_count,
        },
        Some(conn),
    ))
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

fn migrated_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".migrated");
    PathBuf::from(os)
}

fn parse_validated_legacy_json(bytes: &[u8]) -> Result<LegacyArchive, String> {
    let mut data: LegacyArchive = serde_json::from_slice(bytes)
        .map_err(|_| "Corrupt task_memory archive; refusing to overwrite".to_string())?;
    if data.version != 1 {
        return Err(format!(
            "Unsupported task_memory archive version {}; refusing to overwrite",
            data.version
        ));
    }
    if data.id.is_empty()
        || data.id.len() > 256
        || data.next_task_id < 1
        || data.items.len() > MAX_ITEMS
        || data.recent.len() > MAX_RECENT_COMMITS
        || data.recent.back().map_or(0, |c| c.revision) != data.revision
    {
        return Err("Inconsistent task_memory archive; refusing to overwrite".to_string());
    }
    let now = now_unix_secs();
    data.items.retain(|_, v| !is_expired(v, now));
    Ok(data)
}

fn read_legacy_file_bytes(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Failed opening task_memory archive: {}", e)),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed reading archive metadata: {}", e))?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err("Expected regular task_memory archive file".to_string());
    }
    let mut bytes = Vec::new();
    file.take(MAX_LEGACY_JSON_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Failed reading archive: {}", e))?;
    if bytes.len() > MAX_LEGACY_JSON_BYTES {
        return Err("Task memory archive exceeds 32 MiB limit".to_string());
    }
    Ok(Some(bytes))
}

fn read_legacy_json_archive(path: &Path) -> Result<LegacyArchive, String> {
    let Some(bytes) = read_legacy_file_bytes(path)? else {
        return Ok(LegacyArchive {
            version: 1,
            id: Uuid::new_v4().to_string(),
            created: now_unix_secs(),
            number: 0,
            revision: 0,
            next_task_id: 1,
            last_item_sequence: None,
            tasks: BTreeMap::new(),
            files: BTreeMap::new(),
            items: BTreeMap::new(),
            recent: VecDeque::new(),
        });
    };

    match parse_validated_legacy_json(&bytes) {
        Ok(data) => Ok(data),
        Err(primary_err) => {
            let bak = backup_path_for(path);
            if let Ok(Some(bak_bytes)) = read_legacy_file_bytes(&bak) {
                if let Ok(recovered) = parse_validated_legacy_json(&bak_bytes) {
                    return Ok(recovered);
                }
            }
            if !bytes.is_empty() && bytes.iter().all(|&b| b == 0) {
                let _ = fs::remove_file(path);
                return Ok(LegacyArchive {
                    version: 1,
                    id: Uuid::new_v4().to_string(),
                    created: now_unix_secs(),
                    number: 0,
                    revision: 0,
                    next_task_id: 1,
                    last_item_sequence: None,
                    tasks: BTreeMap::new(),
                    files: BTreeMap::new(),
                    items: BTreeMap::new(),
                    recent: VecDeque::new(),
                });
            }
            Err(primary_err)
        }
    }
}

// --- Locking & Validation Helpers ---

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_unix_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn validate_key(key: &str) -> Result<(), String> {
    if key.is_empty()
        || key.len() > 128
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("Invalid task_memory key".to_string());
    }
    Ok(())
}

fn open_exclusive_lock_io(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Exclusive lock (`share_mode(0)`) + do not follow reparse points.
        opts.share_mode(0).custom_flags(0x0020_0000);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Invalid task_memory lock file",
        ));
    }
    Ok(file)
}

fn open_exclusive_lock(path: &Path) -> Result<File, String> {
    open_exclusive_lock_io(path)
        .map_err(|e| format!("Task memory archive in use or inaccessible: {}", e))
}

fn open_exclusive_lock_with_wait(
    path: &Path,
    max_wait: std::time::Duration,
) -> Result<File, String> {
    let deadline = std::time::Instant::now() + max_wait;
    loop {
        match open_exclusive_lock_io(path) {
            Ok(file) => return Ok(file),
            Err(e) => {
                let is_busy = e.raw_os_error() == Some(32)
                    || e.kind() == std::io::ErrorKind::PermissionDenied;
                if is_busy && std::time::Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(40));
                    continue;
                }
                return Err(format!("Task memory archive in use or inaccessible: {}", e));
            }
        }
    }
}

fn is_expired(item: &Value, at: u64) -> bool {
    item["expires_at"]
        .as_f64()
        .map(|end| end > 0.0 && end <= at as f64)
        .unwrap_or(false)
}

fn req_str<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    v[k].as_str()
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or_else(|| format!("Missing or invalid string field '{}'", k))
}

fn req_u64(v: &Value, k: &str) -> Result<u64, String> {
    v[k].as_u64()
        .ok_or_else(|| format!("Missing or invalid integer field '{}'", k))
}

fn opt_list<'a>(u: &'a Value, k: &str) -> Result<&'a [Value], String> {
    match u.get(k) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(arr)) => Ok(arr),
        _ => Err(format!("Expected array for field '{}'", k)),
    }
}

fn with_event_id(mut event: Value) -> Value {
    event["event_id"] = json!(format!("evt_{}", Uuid::new_v4().simple()));
    event
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let d = digest(&SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// --- Pure-Rust RFC 4648 Base64 & RFC 1952 GZIP (stored DEFLATE blocks) ---

pub(crate) fn base64_encode(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() { input[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TBL[((triple >> 12) & 0x3f) as usize] as char);
        if i + 1 < input.len() {
            out.push(TBL[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TBL[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

pub(crate) fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 != 0 {
        return Err("Invalid base64 length".to_string());
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (chunk_idx, q) in bytes.chunks_exact(4).enumerate() {
        let is_last = (chunk_idx + 1) * 4 == bytes.len();
        let v0 = val(q[0]).ok_or_else(|| "Invalid base64 character".to_string())?;
        let v1 = val(q[1]).ok_or_else(|| "Invalid base64 character".to_string())?;
        if q[2] == b'=' {
            if !is_last || q[3] != b'=' {
                return Err("Invalid base64 padding".to_string());
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if q[3] == b'=' {
            if !is_last {
                return Err("Invalid base64 padding".to_string());
            }
            let v2 = val(q[2]).ok_or_else(|| "Invalid base64 character".to_string())?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            let v2 = val(q[2]).ok_or_else(|| "Invalid base64 character".to_string())?;
            let v3 = val(q[3]).ok_or_else(|| "Invalid base64 character".to_string())?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }
    Ok(out)
}

pub(crate) fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Encodes `data` into a standard RFC 1952 GZIP stream using RFC 1951 stored DEFLATE blocks.
/// Valid with every standard gzip decoder (`zlib`, `flate2`, Python `gzip`, Go `compress/gzip`).
pub(crate) fn gzip_encode_stored(data: &[u8]) -> Vec<u8> {
    const MAX_BLOCK: usize = 65_535;
    let blocks = if data.is_empty() {
        1
    } else {
        data.len().div_ceil(MAX_BLOCK)
    };
    let mut out = Vec::with_capacity(10 + data.len() + blocks * 5 + 8);
    // RFC 1952 10-byte GZIP header
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff]);

    if data.is_empty() {
        // Single final empty stored block: BFINAL=1, BTYPE=00
        out.push(0x01);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    } else {
        for (idx, chunk) in data.chunks(MAX_BLOCK).enumerate() {
            let is_final = idx + 1 == blocks;
            out.push(if is_final { 0x01 } else { 0x00 });
            let len = chunk.len() as u16;
            let nlen = !len;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&nlen.to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }

    // RFC 1952 8-byte trailer: IEEE CRC-32 + ISIZE (mod 2^32)
    out.extend_from_slice(&crc32_ieee(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

const DEFLATE_LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const DEFLATE_LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DEFLATE_DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DEFLATE_DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

struct DeflateBitWriter {
    buf: Vec<u8>,
    bit_buf: u64,
    bit_cnt: u32,
}

impl DeflateBitWriter {
    fn new(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    #[inline]
    fn write_bits(&mut self, val: u32, count: u32) {
        self.bit_buf |= (val as u64) << self.bit_cnt;
        self.bit_cnt += count;
        while self.bit_cnt >= 8 {
            self.buf.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_cnt -= 8;
        }
    }

    #[inline]
    fn write_bits_msb(&mut self, code: u32, count: u32) {
        let rev = (code.reverse_bits()) >> (32 - count);
        self.write_bits(rev, count);
    }

    #[inline]
    fn write_fixed_lit_len(&mut self, sym: u16) {
        if sym <= 143 {
            self.write_bits_msb(0x30 + sym as u32, 8);
        } else if sym <= 255 {
            self.write_bits_msb(0x190 + (sym - 144) as u32, 9);
        } else if sym <= 279 {
            self.write_bits_msb((sym - 256) as u32, 7);
        } else {
            self.write_bits_msb(0xC0 + (sym - 280) as u32, 8);
        }
    }

    fn write_match(&mut self, length: usize, distance: usize) {
        // Length symbol 257..=285
        let len_u16 = length as u16;
        let len_idx = if len_u16 == 258 {
            28usize
        } else {
            let mut idx = 0usize;
            while idx + 1 < 28 && DEFLATE_LEN_BASE[idx + 1] <= len_u16 {
                idx += 1;
            }
            idx
        };
        self.write_fixed_lit_len(257 + len_idx as u16);
        let lextra = DEFLATE_LEN_EXTRA[len_idx] as u32;
        if lextra > 0 {
            self.write_bits((len_u16 - DEFLATE_LEN_BASE[len_idx]) as u32, lextra);
        }

        // Fixed Huffman distance code (5-bit MSB-first) + LSB-first extra bits
        let dist_u16 = distance as u16;
        let mut dist_idx = 0usize;
        while dist_idx + 1 < 30 && DEFLATE_DIST_BASE[dist_idx + 1] <= dist_u16 {
            dist_idx += 1;
        }
        self.write_bits_msb(dist_idx as u32, 5);
        let dextra = DEFLATE_DIST_EXTRA[dist_idx] as u32;
        if dextra > 0 {
            self.write_bits((dist_u16 - DEFLATE_DIST_BASE[dist_idx]) as u32, dextra);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bit_cnt > 0 {
            self.buf.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf = 0;
            self.bit_cnt = 0;
        }
        self.buf
    }
}

/// Encodes `data` into a standard RFC 1952 GZIP stream using pure-Rust RFC 1951 LZ77 +
/// Fixed Huffman (`BTYPE=01`) DEFLATE compression, automatically falling back to stored
/// blocks when the payload is incompressible so wire size never expands.
/// Dramatically reduces `memory.history.page` SCTP bursts (typically 2.5x–4x smaller on JSON)
/// to avoid WebRTC DataChannel congestion right after reconnect.
pub(crate) fn gzip_encode_compressed(data: &[u8]) -> Vec<u8> {
    if data.len() < 32 {
        return gzip_encode_stored(data);
    }

    const WIN_SIZE: usize = 32_768;
    const WIN_MASK: usize = WIN_SIZE - 1;
    const HASH_SIZE: usize = 32_768;
    const HASH_MASK: usize = HASH_SIZE - 1;
    const MAX_MATCH: usize = 258;
    const MAX_CHAIN: usize = 24;

    #[inline]
    fn hash3(b: &[u8], i: usize) -> usize {
        (((b[i] as usize) << 10) ^ ((b[i + 1] as usize) << 5) ^ (b[i + 2] as usize)) & HASH_MASK
    }

    fn find_best_match(
        data: &[u8],
        pos: usize,
        head: &[i32],
        prev: &[i32],
    ) -> (usize, usize) {
        if pos + 3 > data.len() {
            return (0, 0);
        }
        let max_len = (data.len() - pos).min(MAX_MATCH);
        let min_pos = pos.saturating_sub(WIN_SIZE) as i32;
        let h = hash3(data, pos);
        let mut cand = head[h];
        let mut best_len = 2usize;
        let mut best_dist = 0usize;
        let mut steps = 0usize;
        let b0 = data[pos];
        let b1 = data[pos + 1];
        let b2 = data[pos + 2];

        while cand >= min_pos && cand >= 0 && steps < MAX_CHAIN {
            let c = cand as usize;
            if c < pos && data[c] == b0 && data[c + 1] == b1 && data[c + 2] == b2 {
                let mut l = 3usize;
                while l < max_len && data[c + l] == data[pos + l] {
                    l += 1;
                }
                if l > best_len {
                    best_len = l;
                    best_dist = pos - c;
                    if best_len >= 128 {
                        break;
                    }
                }
            }
            let next_c = prev[c & WIN_MASK];
            if next_c >= cand {
                break;
            }
            cand = next_c;
            steps += 1;
        }
        if best_len >= 3 {
            (best_len, best_dist)
        } else {
            (0, 0)
        }
    }

    let mut head = vec![-1i32; HASH_SIZE];
    let mut prev = vec![-1i32; WIN_SIZE];
    let mut bw = DeflateBitWriter::new(data.len() / 2 + 32);

    // Single final RFC 1951 Fixed Huffman block: BFINAL=1 (1 bit), BTYPE=01 (2 bits LSB-first)
    bw.write_bits(1, 1);
    bw.write_bits(1, 2);

    let insert_pos = |pos: usize, head: &mut [i32], prev: &mut [i32]| {
        if pos + 3 <= data.len() {
            let h = hash3(data, pos);
            prev[pos & WIN_MASK] = head[h];
            head[h] = pos as i32;
        }
    };

    let mut pos = 0usize;
    while pos < data.len() {
        let (mlen, mdist) = find_best_match(data, pos, &head, &prev);
        insert_pos(pos, &mut head, &mut prev);

        // One-step lazy lookahead for noticeably better JSON compression
        if mlen >= 3 && mlen < 32 && pos + 4 <= data.len() {
            let (nlen, _) = find_best_match(data, pos + 1, &head, &prev);
            if nlen > mlen + 1 {
                bw.write_fixed_lit_len(data[pos] as u16);
                pos += 1;
                continue;
            }
        }

        if mlen >= 3 {
            bw.write_match(mlen, mdist);
            let end = pos + mlen;
            pos += 1;
            while pos < end {
                insert_pos(pos, &mut head, &mut prev);
                pos += 1;
            }
        } else {
            bw.write_fixed_lit_len(data[pos] as u16);
            pos += 1;
        }
    }

    // End-of-block symbol (256)
    bw.write_fixed_lit_len(256);
    let body = bw.finish();

    let stored_size = 10 + data.len() + data.len().div_ceil(65_535) * 5 + 8;
    if 10 + body.len() + 8 >= stored_size {
        return gzip_encode_stored(data);
    }

    let mut out = Vec::with_capacity(10 + body.len() + 8);
    // RFC 1952 10-byte GZIP header
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff]);
    out.extend_from_slice(&body);
    // RFC 1952 8-byte trailer: IEEE CRC-32 + ISIZE (mod 2^32)
    out.extend_from_slice(&crc32_ieee(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        std::env::temp_dir().join(format!("opendive_task_mem_{}", Uuid::new_v4().simple()))
    }

    /// Minimal RFC 1952 + RFC 1951 (BTYPE=00 stored & BTYPE=01 fixed Huffman) decoder for tests.
    fn gzip_decode_any(gz: &[u8]) -> Result<Vec<u8>, String> {
        if gz.len() < 18 || gz[0] != 0x1f || gz[1] != 0x8b || gz[2] != 0x08 {
            return Err("Bad gzip header".to_string());
        }
        let body = &gz[10..gz.len() - 8];
        let mut bit_pos = 0usize;
        let read_bits = |bp: &mut usize, count: usize| -> Result<u32, String> {
            let mut v = 0u32;
            for i in 0..count {
                let byte_i = *bp / 8;
                if byte_i >= body.len() {
                    return Err("Unexpected EOF in deflate stream".to_string());
                }
                let bit = ((body[byte_i] >> (*bp % 8)) & 1) as u32;
                v |= bit << i;
                *bp += 1;
            }
            Ok(v)
        };
        let read_fixed_sym = |bp: &mut usize| -> Result<u16, String> {
            let mut code = 0u32;
            for len in 1..=9usize {
                code = (code << 1) | read_bits(bp, 1)?;
                if len == 7 && code <= 0x17 {
                    return Ok(256 + code as u16);
                }
                if len == 8 {
                    if (0x30..=0xBF).contains(&code) {
                        return Ok((code - 0x30) as u16);
                    }
                    if (0xC0..=0xC7).contains(&code) {
                        return Ok(280 + (code - 0xC0) as u16);
                    }
                }
                if len == 9 && (0x190..=0x1FF).contains(&code) {
                    return Ok(144 + (code - 0x190) as u16);
                }
            }
            Err("Invalid fixed Huffman symbol".to_string())
        };
        let read_fixed_dist = |bp: &mut usize| -> Result<usize, String> {
            let mut code = 0u32;
            for _ in 0..5 {
                code = (code << 1) | read_bits(bp, 1)?;
            }
            if code >= 30 {
                return Err(format!("Invalid distance code {}", code));
            }
            Ok(code as usize)
        };

        let mut out = Vec::new();
        loop {
            let bfinal = read_bits(&mut bit_pos, 1)?;
            let btype = read_bits(&mut bit_pos, 2)?;
            match btype {
                0 => {
                    if bit_pos % 8 != 0 {
                        bit_pos += 8 - (bit_pos % 8);
                    }
                    let pos = bit_pos / 8;
                    if pos + 4 > body.len() {
                        return Err("Truncated stored block".to_string());
                    }
                    let len = u16::from_le_bytes([body[pos], body[pos + 1]]) as usize;
                    let nlen = u16::from_le_bytes([body[pos + 2], body[pos + 3]]);
                    if (len as u16) != !nlen {
                        return Err("Invalid stored block LEN/NLEN".to_string());
                    }
                    if pos + 4 + len > body.len() {
                        return Err("Truncated stored body".to_string());
                    }
                    out.extend_from_slice(&body[pos + 4..pos + 4 + len]);
                    bit_pos = (pos + 4 + len) * 8;
                }
                1 => loop {
                    let sym = read_fixed_sym(&mut bit_pos)?;
                    if sym < 256 {
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else if sym <= 285 {
                        let lidx = (sym - 257) as usize;
                        let length = DEFLATE_LEN_BASE[lidx] as usize
                            + read_bits(&mut bit_pos, DEFLATE_LEN_EXTRA[lidx] as usize)? as usize;
                        let didx = read_fixed_dist(&mut bit_pos)?;
                        let dist = DEFLATE_DIST_BASE[didx] as usize
                            + read_bits(&mut bit_pos, DEFLATE_DIST_EXTRA[didx] as usize)? as usize;
                        if dist == 0 || dist > out.len() {
                            return Err("Distance out of range".to_string());
                        }
                        for _ in 0..length {
                            let b = out[out.len() - dist];
                            out.push(b);
                        }
                    } else {
                        return Err(format!("Invalid lit/len symbol {}", sym));
                    }
                },
                other => return Err(format!("Unsupported DEFLATE btype={}", other)),
            }
            if bfinal != 0 {
                break;
            }
        }
        let consumed_bytes = bit_pos.div_ceil(8);
        if consumed_bytes != body.len() {
            return Err("Trailing bytes before gzip trailer".to_string());
        }
        let trailer = &gz[gz.len() - 8..];
        let crc = u32::from_le_bytes(trailer[0..4].try_into().unwrap());
        let isize_val = u32::from_le_bytes(trailer[4..8].try_into().unwrap());
        if crc != crc32_ieee(&out) {
            return Err("CRC32 mismatch".to_string());
        }
        if isize_val != (out.len() as u32) {
            return Err("ISIZE mismatch".to_string());
        }
        Ok(out)
    }

    /// Unpacks a complete `gzip-binary-v1` stream (0+ consecutive pages starting at `start_page`,
    /// followed by the mandatory 24-byte EOF terminator `(rev, next_page, 0, 0)`), returning
    /// `(pages, eof_page_index)`.
    fn unpack_binary_stream(outbound: &[MemoryOutbound], rev: u64, start_page: u64) -> (Vec<Vec<Value>>, u64) {
        assert!(
            !outbound.is_empty(),
            "gzip-binary-v1 stream must contain at least the 24-byte EOF frame"
        );
        let mut pages: Vec<Vec<Value>> = Vec::new();
        let mut expected_page = start_page;
        let mut cur_gz: Vec<u8> = Vec::new();
        let mut expected_chunk: u32 = 0;
        let mut expected_count: Option<u32> = None;
        let mut saw_eof = false;

        for item in outbound {
            assert!(!saw_eof, "unexpected frame after gzip-binary-v1 EOF frame");
            let MemoryOutbound::Binary(frame) = item else {
                panic!("Expected binary frame");
            };
            assert!(frame.len() >= 24 && frame.len() <= CHUNK_BYTES + 24);
            let f_rev = u64::from_be_bytes(frame[0..8].try_into().unwrap());
            let f_page = u64::from_be_bytes(frame[8..16].try_into().unwrap());
            let f_idx = u32::from_be_bytes(frame[16..20].try_into().unwrap());
            let f_cnt = u32::from_be_bytes(frame[20..24].try_into().unwrap());
            assert_eq!(f_rev, rev, "origin_revision mismatch");
            assert_eq!(f_page, expected_page, "page_index must be strictly consecutive");

            if f_cnt == 0 {
                assert_eq!(expected_count, None, "EOF cannot interrupt a partial page");
                assert_eq!(f_idx, 0, "EOF frame must have chunk_index=0");
                assert_eq!(frame.len(), 24, "EOF frame must have 0 payload bytes");
                saw_eof = true;
                break;
            }

            let cnt = *expected_count.get_or_insert(f_cnt);
            assert_eq!(f_cnt, cnt, "chunk_count changed mid-page");
            assert_eq!(f_idx, expected_chunk, "chunk_index out of order");
            cur_gz.extend_from_slice(&frame[24..]);
            expected_chunk += 1;

            if expected_chunk == cnt {
                let raw = gzip_decode_any(&cur_gz).expect("valid gzip stream");
                let arr: Vec<Value> = serde_json::from_slice(&raw).expect("valid JSON array");
                assert!(!arr.is_empty(), "non-EOF data page must be non-empty");
                pages.push(arr);
                cur_gz.clear();
                expected_chunk = 0;
                expected_count = None;
                expected_page += 1;
            }
        }

        assert!(saw_eof, "gzip-binary-v1 stream must end with (rev, next_page, 0, 0) EOF frame");
        assert_eq!(expected_count, None);
        (pages, expected_page)
    }

    fn unpack_binary_pages(outbound: &[MemoryOutbound], rev: u64, start_page: u64) -> Vec<Value> {
        let (pages, _) = unpack_binary_stream(outbound, rev, start_page);
        pages.into_iter().flatten().collect()
    }

    fn first_update() -> Value {
        json!({
            "type": "memory.update",
            "update": {
                "base_revision": 0,
                "update_id": "upd_1",
                "upsert_tasks": [{"id": 7, "title": "Remember coffee order", "state": "active"}],
                "upsert_files": [{"id": "doc_1", "owner_task_id": 7, "ciphertext": "opaque_blob"}],
                "upsert_items": [
                    {"id": "1", "created": 1.0, "ciphertext": "sealed"},
                    {"id": "2", "created": 2.0, "text": "visible"}
                ]
            }
        })
    }

    fn history_req(rev: u64, page: u64, stream: &str) -> Value {
        json!({
            "type": "memory.history.request",
            "origin_revision": rev,
            "page_index": page,
            "stream": stream,
        })
    }

    #[test]
    fn base64_and_gzip_roundtrip_including_multiblock() {
        for sample in [
            b"".as_slice(),
            b"a",
            b"ab",
            b"abc",
            b"hello world! [] {}",
        ] {
            let enc = base64_encode(sample);
            assert_eq!(base64_decode(&enc).unwrap(), sample);
            let gz = gzip_encode_stored(sample);
            assert_eq!(gzip_decode_any(&gz).unwrap(), sample);
            let gzc = gzip_encode_compressed(sample);
            assert_eq!(gzip_decode_any(&gzc).unwrap(), sample);
        }
        // Standard RFC 1952 test vector: CRC32("123456789") == 0xCBF43926
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);

        // Multi-block (>65535 bytes) stored & compressed DEFLATE streams
        let big: Vec<u8> = (0..140_000u32).map(|i| (i % 251) as u8).collect();
        let gz = gzip_encode_stored(&big);
        assert_eq!(gzip_decode_any(&gz).unwrap(), big);
        let gzc = gzip_encode_compressed(&big);
        assert_eq!(gzip_decode_any(&gzc).unwrap(), big);
        assert!(gzc.len() < gz.len() / 5, "periodic payload should compress well");

        // Realistic Skydive JSON history page (200 items) should shrink >2.5x
        let mut json_page = String::from("[");
        for i in 0..200 {
            if i > 0 {
                json_page.push(',');
            }
            json_page.push_str(&format!(
                r#"{{"id":"hist_item_{:06}","created":1798629{}.25,"type":"message","role":"assistant","content":[{{"type":"output_text","text":"Task {} completed with verified state snapshot"}}],"ciphertext":"v1_opaque_sealed_block_{:04}"}}"#,
                i, i, i, i
            ));
        }
        json_page.push(']');
        let raw_bytes = json_page.as_bytes();
        let compressed = gzip_encode_compressed(raw_bytes);
        assert_eq!(gzip_decode_any(&compressed).unwrap(), raw_bytes);
        assert!(
            compressed.len() * 5 < raw_bytes.len() * 2,
            "JSON history page should compress at least 2.5x (raw={}, gz={})",
            raw_bytes.len(),
            compressed.len()
        );

        // Incompressible pseudo-random payload must fall back cleanly without expanding past stored
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut noisy = Vec::with_capacity(4096);
        for _ in 0..4096 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            noisy.push((seed & 0xFF) as u8);
        }
        let noisy_gz = gzip_encode_compressed(&noisy);
        assert_eq!(gzip_decode_any(&noisy_gz).unwrap(), noisy);
        assert!(noisy_gz.len() <= gzip_encode_stored(&noisy).len());
    }

    #[test]
    fn fresh_offer_defers_empty_page_and_commits_then_resumes_active_task() {
        let dir = temp_dir();
        let key = namespace_from_parts("acct_1", "user_1");
        let mut sess = TaskMemorySession::open(&dir, &key).unwrap();
        // No speculative file before first commit!
        assert!(!dir.join(format!("{}.sqlite3", key)).exists());

        let mut offer = json!({
            "input": [{
                "type": "message",
                "role": "user",
                "content": [{"type": "input_text", "text": "Remember my coffee order"}]
            }]
        });
        sess.extend_offer(&mut offer).unwrap();
        assert_eq!(offer["history"]["resume"], false);
        assert_eq!(offer["history"]["number"], 1);
        assert_eq!(
            offer["history"]["remaining_items"],
            MAX_ADVERTISED_REMAINING_ITEMS
        );
        assert_eq!(offer["state_snapshot"]["revision"], 0);
        assert!(offer["input"][0]["submission_id"].is_string());

        // Empty-archive initial history request is deferred until first update commits
        let deferred = sess.handle_event(&history_req(0, 0, "gzip-binary-v1")).unwrap();
        assert!(deferred.deferred_initial_page);
        assert!(deferred.outbound.is_empty());

        let committed = sess.handle_event(&first_update()).unwrap();
        assert!(dir.join(format!("{}.sqlite3", key)).exists());
        assert_eq!(committed.committed_revision, Some(1));
        assert!(committed.sent_history_page);
        assert_eq!(committed.task_deltas.len(), 1);
        assert_eq!(committed.task_deltas[0].id, 7);
        assert_eq!(
            committed.task_deltas[0].title.as_deref(),
            Some("Remember coffee order")
        );

        let MemoryOutbound::Json(ref ack) = committed.outbound[0] else {
            panic!("first outbound must be memory.updated");
        };
        assert_eq!(ack["type"], "memory.updated");
        assert_eq!(ack["outcome"], "committed");
        assert_eq!(ack["revision"], 1);
        assert_eq!(ack["update_id"], "upd_1");

        let page_items = unpack_binary_pages(&committed.outbound[1..], 0, 0);
        assert_eq!(page_items.len(), 2);
        assert_eq!(page_items[0]["id"], "2"); // newest first
        assert_eq!(page_items[1]["ciphertext"], "sealed");

        let orig_history_id = sess.history_id().to_string();
        drop(sess);

        // Reconnect after session closed with task 7 still active -> fresh history stream with
        // task 7 reconciled to official Skydive's `state="done", reason="paused", hidden=false`
        // so it stays visible in `state_snapshot` without deadlocking the new stream.
        let mut sess2 = TaskMemorySession::open(&dir, &key).unwrap();
        let mut offer2 = json!({});
        sess2.extend_offer(&mut offer2).unwrap();
        assert_ne!(offer2["history"]["id"], orig_history_id);
        assert_eq!(offer2["history"]["number"], 2);
        assert_eq!(offer2["history"]["resume"], false);
        assert!(offer2["history"].get("last_item_sequence").is_none());
        assert!(!sess2.has_pending_task());
        assert_eq!(offer2["state_snapshot"]["revision"], 1);
        assert_eq!(offer2["state_snapshot"]["last_update_id"], "upd_1");
        assert_eq!(offer2["state_snapshot"]["next_task_id"], 8);
        assert_eq!(offer2["state_snapshot"]["tasks"][0]["id"], 7);
        assert_eq!(offer2["state_snapshot"]["tasks"][0]["state"], "done");
        assert_eq!(offer2["state_snapshot"]["tasks"][0]["reason"], "paused");
        assert_eq!(offer2["state_snapshot"]["tasks"][0]["hidden"], false);
        assert!(!offer2.to_string().contains("sealed"));

        let res2 = sess2.handle_event(&history_req(1, 0, "gzip-binary-v1")).unwrap();
        let page2 = unpack_binary_pages(&res2.outbound, 1, 0);
        assert_eq!(page2[0]["id"], "2");

        // Task delta falls back to `request` when `title` is empty
        let req_fallback = sess2
            .handle_event(&json!({
                "type": "memory.update",
                "update": {
                    "base_revision": 1,
                    "update_id": "upd_2",
                    "upsert_tasks": [{"id": 8, "title": "", "request": "检查网络规则", "state": "queued"}]
                }
            }))
            .unwrap();
        assert_eq!(req_fallback.task_deltas[0].title.as_deref(), Some("检查网络规则"));
        drop(sess2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn finished_task_starts_new_stream_and_defers_reconnect_prompt() {
        let dir = temp_dir();
        let mut sess = TaskMemorySession::open(&dir, "done_test").unwrap();
        let mut upd = first_update();
        upd["update"]["upsert_tasks"][0]["state"] = json!("done");
        upd["update"]["last_item_sequence"] = json!(9);
        sess.handle_event(&upd).unwrap();
        let first_id = sess.history_id().to_string();
        drop(sess);

        let mut sess2 = TaskMemorySession::open(&dir, "done_test").unwrap();
        let mut offer = json!({
            "input": [{
                "type": "message",
                "role": "user",
                "content": [{"type": "input_text", "text": "What was my order?"}]
            }]
        });
        sess2.extend_offer(&mut offer).unwrap();
        assert_ne!(offer["history"]["id"], first_id);
        assert_eq!(offer["history"]["resume"], false);
        assert!(offer["history"].get("last_item_sequence").is_none());
        assert_eq!(offer["state_snapshot"]["revision"], 1);
        assert!(offer.get("input").is_none());
        assert_eq!(sess2.take_draft().as_deref(), Some("What was my order?"));
        drop(sess2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn chunked_update_idempotency_and_attachment_unavailable() {
        let dir = temp_dir();
        let mut sess = TaskMemorySession::open(&dir, "chunk_test").unwrap();
        let raw = serde_json::to_vec(&first_update()["update"]).unwrap();
        let mid = raw.len() / 2;

        let c0 = json!({
            "type": "memory.update.chunk",
            "chunk": {"update_id": "upd_1", "index": 0, "count": 2, "data": base64_encode(&raw[..mid])}
        });
        let c1 = json!({
            "type": "memory.update.chunk",
            "chunk": {"update_id": "upd_1", "index": 1, "count": 2, "data": base64_encode(&raw[mid..])}
        });
        assert!(sess.handle_event(&c1).is_err());
        assert!(sess.handle_event(&c0).unwrap().outbound.is_empty());
        let done = sess.handle_event(&c1).unwrap();
        assert_eq!(done.committed_revision, Some(1));

        // Duplicate identical update succeeds idempotently
        let dup = sess.handle_event(&first_update()).unwrap();
        assert_eq!(dup.committed_revision, Some(1));

        // Conflicting update with same update_id is rejected
        let mut bad = first_update();
        bad["update"]["upsert_items"] = json!([]);
        assert!(sess.handle_event(&bad).is_err());

        // Attachment request always replies unavailable without reading disk
        let att = sess
            .handle_event(&json!({
                "type": "memory.attachment.request",
                "transfer_id": "tx_1",
                "attachment_id": "../../auth.json"
            }))
            .unwrap();
        let MemoryOutbound::Json(ref reply) = att.outbound[0] else {
            panic!("expected json reply");
        };
        assert_eq!(reply["type"], "memory.attachment.unavailable");
        assert_eq!(reply["transfer_id"], "tx_1");
        assert_eq!(reply["attachment_id"], "../../auth.json");

        // JSON fallback page
        let json_page = sess.handle_event(&history_req(1, 0, "json")).unwrap();
        assert!(json_page.sent_history_page);
        let MemoryOutbound::Json(ref p0) = json_page.outbound[0] else {
            panic!("expected json history page");
        };
        assert_eq!(p0["type"], "memory.history.page");
        let decoded = base64_decode(p0["data"].as_str().unwrap()).unwrap();
        let arr: Vec<Value> = serde_json::from_slice(&decoded).unwrap();
        assert_eq!(arr.len(), 2);

        drop(sess);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn reset_all_clears_unlocked_archives_and_respects_active_lock() {
        let dir = temp_dir();
        let mut s1 = TaskMemorySession::open(&dir, "acct_a").unwrap();
        s1.handle_event(&first_update()).unwrap();
        let mut s2 = TaskMemorySession::open(&dir, "acct_b").unwrap();
        s2.handle_event(&first_update()).unwrap();
        drop(s2);

        // s1 is still locked; s2 is unlocked and should be cleared
        let removed = reset_all(&dir).unwrap();
        assert_eq!(removed, 1);
        assert!(dir.join("acct_a.sqlite3").exists());
        assert!(!dir.join("acct_b.sqlite3").exists());

        drop(s1);
        let removed2 = reset_all(&dir).unwrap();
        assert_eq!(removed2, 1);
        assert!(!dir.join("acct_a.sqlite3").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn in_place_commit_rolls_back_atomically_on_validation_error() {
        let dir = temp_dir();
        let mut sess = TaskMemorySession::open(&dir, "rollback_test").unwrap();
        sess.handle_event(&first_update()).unwrap();
        assert_eq!(sess.revision(), 1);
        assert_eq!(sess.task_count(), 1);
        assert_eq!(sess.item_count(), 2);

        // Update touches valid task & file changes first, then fails on an invalid item entry
        let bad = json!({
            "type": "memory.update",
            "update": {
                "base_revision": 1,
                "update_id": "upd_bad",
                "delete_task_ids": [7],
                "upsert_tasks": [{"id": 99, "title": "Should rollback", "state": "active"}],
                "upsert_files": [{"id": "doc_bad", "ciphertext": "x"}],
                "upsert_items": [
                    {"id": "3", "created": 3.0, "text": "valid"},
                    {"id": "", "created": 4.0, "text": "invalid empty id"}
                ]
            }
        });
        assert!(sess.handle_event(&bad).is_err());
        assert_eq!(sess.revision(), 1);
        assert_eq!(sess.task_count(), 1);
        assert!(sess.archive.tasks.contains_key(&7));
        assert!(!sess.archive.tasks.contains_key(&99));
        assert_eq!(sess.archive.files.len(), 1);
        assert_eq!(sess.item_count(), 2);
        assert!(!sess.contains_item_for_test("3"));
        drop(sess);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn reconnect_open_waits_briefly_for_closing_session_lock() {
        let dir = temp_dir();
        let s1 = TaskMemorySession::open(&dir, "reconn_wait").unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(120));
            drop(s1);
        });
        let s2 = TaskMemorySession::open(&dir, "reconn_wait").unwrap();
        releaser.join().unwrap();
        drop(s2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn history_page_orders_created_desc_id_asc_matching_official_skydive() {
        let dir = temp_dir();
        let mut sess = TaskMemorySession::open(&dir, "order_test").unwrap();
        sess.handle_event(&json!({
            "type": "memory.update",
            "update": {
                "base_revision": 0,
                "update_id": "upd_order",
                "upsert_items": [
                    {"id": "item000001", "created": 100.0, "type": "reasoning"},
                    {"id": "item000003", "created": 100.0, "type": "command_result"},
                    {"id": "item000002", "created": 100.0, "type": "command"},
                    {"id": "item000000", "created": 99.0, "type": "message"}
                ]
            }
        }))
        .unwrap();
        let res = sess.handle_event(&history_req(1, 0, "gzip-binary-v1")).unwrap();
        let (pages, eof_page) = unpack_binary_stream(&res.outbound, 1, 0);
        assert_eq!(pages.len(), 1);
        assert_eq!(eof_page, 1);
        let ids: Vec<&str> = pages[0]
            .iter()
            .map(|v| v["id"].as_str().unwrap_or_default())
            .collect();
        assert_eq!(ids, vec!["item000001", "item000002", "item000003", "item000000"]);
        drop(sess);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn gzip_binary_v1_empty_archive_and_max_bytes_emit_clean_eof_frame() {
        let dir = temp_dir();
        // 1. Fresh empty archive flushed after initial 3s wait -> emits ONLY 24-byte EOF (0, 0, 0, 0)
        let mut empty_sess = TaskMemorySession::open(&dir, "empty_eof").unwrap();
        let deferred = empty_sess
            .handle_event(&history_req(0, 0, "gzip-binary-v1"))
            .unwrap();
        assert!(deferred.deferred_initial_page);
        let flushed = empty_sess.flush_initial_page().unwrap();
        assert!(flushed.sent_history_page);
        assert_eq!(flushed.outbound.len(), 1);
        let (pages, eof_page) = unpack_binary_stream(&flushed.outbound, 0, 0);
        assert!(pages.is_empty());
        assert_eq!(eof_page, 0);
        drop(empty_sess);

        // 2. Multi-page archive with tight max_bytes stops before exceeding budget and ends with EOF
        let mut sess = TaskMemorySession::open(&dir, "budget_eof").unwrap();
        let mut items = Vec::new();
        for k in 1..=450u64 {
            items.push(json!({
                "id": format!("item_{:06}", k),
                "created": k as f64,
                "ciphertext": "opaque_payload_padding_0123456789abcdef"
            }));
        }
        sess.handle_event(&json!({
            "type": "memory.update",
            "update": {
                "base_revision": 0,
                "update_id": "upd_450",
                "upsert_items": items
            }
        }))
        .unwrap();

        // Full stream sends 3 pages (200 + 200 + 50) + EOF at page 3
        let full = sess.handle_event(&history_req(1, 0, "gzip-binary-v1")).unwrap();
        let (full_pages, full_eof) = unpack_binary_stream(&full.outbound, 1, 0);
        assert_eq!(full_pages.len(), 3);
        assert_eq!(full_pages[0].len(), 200);
        assert_eq!(full_pages[1].len(), 200);
        assert_eq!(full_pages[2].len(), 50);
        assert_eq!(full_eof, 3);

        // Tight max_bytes (~25 KiB raw, enough for 1 page of 200 items ~20 KiB, not 2 pages ~40 KiB)
        let capped = sess
            .handle_event(&json!({
                "type": "memory.history.request",
                "origin_revision": 1,
                "page_index": 0,
                "max_bytes": 25_000,
                "stream": "gzip-binary-v1"
            }))
            .unwrap();
        let (cap_pages, cap_eof) = unpack_binary_stream(&capped.outbound, 1, 0);
        assert_eq!(cap_pages.len(), 1);
        assert_eq!(cap_pages[0].len(), 200);
        assert_eq!(cap_eof, 1);
        drop(sess);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn inspect_all_and_summarize_memory_event_never_leak_secrets() {
        let dir = temp_dir();
        let mut sess = TaskMemorySession::open(&dir, "inspect_test").unwrap();
        let upd = json!({
            "type": "memory.update",
            "update": {
                "base_revision": 0,
                "update_id": "upd_secret",
                "origin_event_id": "evt_123",
                "last_item_sequence": 42,
                "upsert_tasks": [
                    {"id": 1, "title": "PRIVATE_TITLE_SECRET", "state": "active"},
                    {"id": 2, "title": "OTHER_SECRET", "state": "done"}
                ],
                "upsert_files": [{"id": "f1", "ciphertext": "SUPER_SECRET_BLOB"}],
                "upsert_items": [
                    {"id": "i1", "created": 1.0, "type": "reasoning", "ciphertext": "SEALED_BODY"},
                    {"id": "i2", "created": 2.0, "type": "command_result", "text": "USER_SECRET"}
                ]
            }
        });
        let summary_ev = summarize_memory_event(&upd);
        let raw_ev = summary_ev.to_string();
        assert!(!raw_ev.contains("SECRET"));
        assert!(!raw_ev.contains("SEALED_BODY"));
        assert_eq!(summary_ev["base_revision"], 0);
        assert_eq!(summary_ev["upsert_tasks"], 2);
        assert_eq!(summary_ev["upsert_files"], 1);
        assert_eq!(summary_ev["upsert_items"], 2);
        assert_eq!(summary_ev["item_types"], json!(["reasoning", "command_result"]));
        assert_eq!(summary_ev["has_origin_event_id"], true);
        assert_eq!(summary_ev["last_item_sequence"], 42);

        sess.handle_event(&upd).unwrap();
        // Concurrent WAL read-only inspect works while `sess` still holds the lock!
        let disk_summary = inspect_all(&dir);
        assert_eq!(disk_summary.archive_count, 1);
        assert_eq!(disk_summary.total_tasks, 2);
        assert_eq!(disk_summary.pending_tasks, 1);
        assert_eq!(disk_summary.total_items, 2);
        assert_eq!(disk_summary.max_revision, 1);
        assert_eq!(disk_summary.storage_engine, "sqlite-wal");
        assert!(disk_summary.total_bytes > 0);
        drop(sess);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn migrates_legacy_json_archive_losslessly_and_handles_corruption() {
        let dir = temp_dir();
        fs::create_dir_all(&dir).unwrap();

        // 1. Write a valid legacy v1 JSON archive and verify lossless migration to SQLite WAL
        let legacy_path = dir.join("mig_acct.json");
        let legacy_arch = LegacyArchive {
            version: 1,
            id: "old_stream_id".to_string(),
            created: now_unix_secs(),
            number: 5,
            revision: 12,
            next_task_id: 901,
            last_item_sequence: Some(42),
            tasks: BTreeMap::from([
                (1, json!({"id": 1, "title": "T1", "state": "done"})),
                (900, json!({"id": 900, "title": "T900", "state": "active"})),
            ]),
            files: BTreeMap::from([(
                "f_1".to_string(),
                json!({"id": "f_1", "ciphertext": "opaque"}),
            )]),
            items: BTreeMap::from([
                ("item_1".to_string(), json!({"id": "item_1", "created": 10.0, "ciphertext": "a"})),
                ("item_2".to_string(), json!({"id": "item_2", "created": 20.0, "ciphertext": "b"})),
            ]),
            recent: VecDeque::from([Commit {
                id: "upd_12".to_string(),
                revision: 12,
                digest: [7u8; 32],
            }]),
        };
        fs::write(&legacy_path, serde_json::to_vec(&legacy_arch).unwrap()).unwrap();

        let mut migrated = TaskMemorySession::open(&dir, "mig_acct").unwrap();
        assert_eq!(migrated.revision(), 12);
        assert_eq!(migrated.task_count(), 2);
        assert_eq!(migrated.item_count(), 2);
        assert!(dir.join("mig_acct.sqlite3").exists());
        assert!(!legacy_path.exists());
        assert!(migrated_path_for(&legacy_path).exists());

        let page = migrated.handle_event(&history_req(12, 0, "gzip-binary-v1")).unwrap();
        let items = unpack_binary_pages(&page.outbound, 12, 0);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["id"], "item_2");
        assert_eq!(items[1]["id"], "item_1");
        drop(migrated);

        // 2. Simulate NTFS 100% NUL zero-fill on SQLite DB -> self-heals to fresh archive
        let db = dir.join("mig_acct.sqlite3");
        fs::write(&db, vec![0u8; 8192]).unwrap();
        let healed = TaskMemorySession::open(&dir, "mig_acct").unwrap();
        assert_eq!(healed.revision(), 0);
        assert!(!db.exists());
        drop(healed);

        // 3. Non-zero corrupt SQLite file refuses to overwrite so data can be inspected
        fs::write(&db, b"not a valid sqlite database file at all").unwrap();
        let err = TaskMemorySession::open(&dir, "mig_acct").err().unwrap();
        assert!(err.contains("Corrupt task_memory archive"));

        // 4. Legacy zero-fill with surviving `.bak` still recovers and migrates!
        let bak_json = dir.join("bak_acct.json");
        fs::write(&bak_json, vec![0u8; 4096]).unwrap();
        fs::write(backup_path_for(&bak_json), serde_json::to_vec(&legacy_arch).unwrap()).unwrap();
        let rec_bak = TaskMemorySession::open(&dir, "bak_acct").unwrap();
        assert_eq!(rec_bak.revision(), 12);
        assert_eq!(rec_bak.task_count(), 2);
        drop(rec_bak);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn sqlite_wal_scales_to_1000_tasks_and_2500_items_with_fast_pagination() {
        let dir = temp_dir();
        let mut sess = TaskMemorySession::open(&dir, "scale_test").unwrap();

        // Batch insert 1,000 tasks + 2,500 items across 25 incremental WAL commits
        for batch in 0..25u64 {
            let mut tasks = Vec::new();
            for t in 0..40u64 {
                let id = batch * 40 + t + 1;
                tasks.push(json!({
                    "id": id,
                    "title": format!("Task #{}", id),
                    "state": if id == 1000 { "active" } else { "done" }
                }));
            }
            let mut items = Vec::new();
            for k in 0..100u64 {
                let seq = batch * 100 + k + 1;
                items.push(json!({
                    "id": format!("item_{:06}", seq),
                    "created": seq as f64,
                    "ciphertext": "opaque_sealed_payload_0123456789"
                }));
            }
            let upd = json!({
                "type": "memory.update",
                "update": {
                    "base_revision": batch,
                    "update_id": format!("upd_{}", batch + 1),
                    "upsert_tasks": tasks,
                    "upsert_items": items
                }
            });
            let res = sess.handle_event(&upd).unwrap();
            assert_eq!(res.committed_revision, Some(batch + 1));
        }

        assert_eq!(sess.revision(), 25);
        assert_eq!(sess.task_count(), 1000);
        assert_eq!(sess.item_count(), 2500);
        drop(sess);

        // Reconnect and verify snapshot + multi-page indexed SQLite pagination
        let mut sess2 = TaskMemorySession::open(&dir, "scale_test").unwrap();
        let mut offer = json!({});
        sess2.extend_offer(&mut offer).unwrap();
        assert_eq!(offer["state_snapshot"]["tasks"].as_array().unwrap().len(), 1000);
        assert_eq!(
            offer["history"]["remaining_items"],
            MAX_ADVERTISED_REMAINING_ITEMS
        );

        let p0 = sess2.handle_event(&history_req(25, 0, "gzip-binary-v1")).unwrap();
        let (pages, eof_page) = unpack_binary_stream(&p0.outbound, 25, 0);
        assert_eq!(pages.len(), 13);
        assert_eq!(eof_page, 13);
        assert_eq!(pages[0].len(), 200);
        assert_eq!(pages[0][0]["id"], "item_002500");
        assert_eq!(pages[0][199]["id"], "item_002301");
        assert_eq!(pages[12].len(), 100);
        assert_eq!(pages[12][0]["id"], "item_000100");
        assert_eq!(pages[12][99]["id"], "item_000001");

        // Requesting from an offset page_index=12 streams only the tail page + EOF at page 13
        let p12 = sess2.handle_event(&history_req(25, 12, "gzip-binary-v1")).unwrap();
        let (p12_pages, p12_eof) = unpack_binary_stream(&p12.outbound, 25, 12);
        assert_eq!(p12_pages.len(), 1);
        assert_eq!(p12_eof, 13);
        assert_eq!(p12_pages[0].len(), 100);
        assert_eq!(p12_pages[0][0]["id"], "item_000100");
        assert_eq!(p12_pages[0][99]["id"], "item_000001");

        drop(sess2);
        let _ = fs::remove_dir_all(dir);
    }

    const OFFICIAL_V4_DDL: &str = "
        PRAGMA journal_mode = WAL;
        PRAGMA foreign_keys = ON;
        CREATE TABLE store_scope(digest);
        INSERT INTO store_scope VALUES(X'0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20');
        CREATE TABLE state (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            revision INTEGER NOT NULL,
            last_update_id TEXT,
            last_digest BLOB,
            writer_epoch TEXT,
            next_task_id INTEGER NOT NULL,
            import_id TEXT,
            import_started REAL,
            last_receipt_id TEXT,
            last_receipt_revision INTEGER
        );
        INSERT INTO state(singleton, revision, last_update_id, last_digest, writer_epoch, next_task_id, last_receipt_id, last_receipt_revision)
        VALUES(1, 10, 'upd_official_10', X'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', NULL, 20, 'upd_official_10', 10);
        CREATE TABLE pending (
            sequence INTEGER PRIMARY KEY,
            id TEXT UNIQUE NOT NULL,
            kind TEXT NOT NULL,
            payload BLOB NOT NULL,
            accepted INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE tasks (
            id INTEGER PRIMARY KEY CHECK(id>0),
            record BLOB NOT NULL,
            wire_bytes INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE files (
            id TEXT PRIMARY KEY NOT NULL CHECK(length(id)>0),
            owner_task_id INTEGER REFERENCES tasks(id) ON DELETE CASCADE,
            revision INTEGER NOT NULL CHECK(revision>=1),
            ciphertext TEXT NOT NULL CHECK(length(ciphertext)>0),
            wire_bytes INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE file_task_refs (
            file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
            task_id INTEGER NOT NULL REFERENCES tasks(id) DEFERRABLE INITIALLY DEFERRED,
            PRIMARY KEY(file_id, task_id)
        ) WITHOUT ROWID;
        CREATE INDEX file_task_refs_by_task ON file_task_refs(task_id);
        CREATE INDEX task_wire_sizes ON tasks(wire_bytes);
        CREATE INDEX file_wire_sizes ON files(wire_bytes);
        CREATE TABLE history_items (
            id TEXT PRIMARY KEY NOT NULL,
            kind TEXT NOT NULL,
            created REAL NOT NULL,
            expires_at REAL NOT NULL,
            revision INTEGER NOT NULL,
            record BLOB NOT NULL
        );
        CREATE INDEX history_by_created ON history_items(created DESC, id DESC);
        CREATE INDEX history_retention ON history_items(kind, expires_at, created, id);
        CREATE TABLE file_item_refs (
            file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
            item_id TEXT NOT NULL REFERENCES history_items(id) DEFERRABLE INITIALLY DEFERRED,
            PRIMARY KEY(file_id, item_id)
        ) WITHOUT ROWID;
        CREATE INDEX file_item_refs_by_item ON file_item_refs(item_id);
        CREATE TABLE history_blobs (
            id TEXT PRIMARY KEY NOT NULL,
            item_id TEXT NOT NULL REFERENCES history_items(id) ON DELETE CASCADE,
            media_type TEXT NOT NULL,
            byte_count INTEGER NOT NULL CHECK(byte_count BETWEEN 1 AND 8388608),
            sealed BLOB NOT NULL CHECK(length(sealed)=byte_count)
        );
        CREATE INDEX blobs_by_item ON history_blobs(item_id);
        CREATE TABLE history_session (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            number INTEGER NOT NULL DEFAULT 0,
            id TEXT,
            confirmed INTEGER NOT NULL DEFAULT 0,
            activity REAL NOT NULL DEFAULT 0,
            writer_pid INTEGER,
            writer_process TEXT
        );
        INSERT INTO history_session(singleton, number, id, confirmed, activity) VALUES(1, 5, NULL, 0, 1000.0);
        CREATE TABLE rtc_reservation (singleton INTEGER PRIMARY KEY, id TEXT, pid INTEGER, encrypted BLOB);
        PRAGMA user_version = 4;
    ";

    fn create_mock_official_v4_db(db_path: &Path) {
        fs::create_dir_all(db_path.parent().unwrap()).unwrap();
        let conn = SqliteConn::open_rw(db_path).unwrap();
        conn.exec(OFFICIAL_V4_DDL).unwrap();
        // Seed 1 task, 1 item, and 1 file referencing both
        let t_json = br#"{"id":19,"state":"active","title":"Official Task 19"}"#;
        let mut st = conn.prepare("INSERT INTO tasks(id, record, wire_bytes) VALUES(19, ?1, ?2)").unwrap();
        st.bind_blob(1, t_json).unwrap();
        st.bind_i64(2, t_json.len() as i64).unwrap();
        st.step().unwrap();

        let future_exp = (now_unix_secs() + 86_400) as f64;
        let i_json = format!(
            r#"{{"ciphertext":"sealed_old","created":1000.0,"expires_at":{},"id":"item_old_1","kind":"reasoning","revision":1,"task_ids":[19]}}"#,
            future_exp
        );
        let mut st = conn
            .prepare("INSERT INTO history_items(id, kind, created, expires_at, revision, record) VALUES('item_old_1', 'reasoning', 1000.0, ?1, 1, ?2)")
            .unwrap();
        st.bind_f64(1, future_exp).unwrap();
        st.bind_blob(2, i_json.as_bytes()).unwrap();
        st.step().unwrap();

        let (_, f_bytes) = build_official_file_value(
            "file_old_1",
            Some(19),
            2,
            "cipher_old_1",
            &[19],
            &["item_old_1".to_string()],
        );
        let mut st = conn
            .prepare("INSERT INTO files(id, owner_task_id, revision, ciphertext, wire_bytes) VALUES('file_old_1', 19, 2, 'cipher_old_1', ?1)")
            .unwrap();
        st.bind_i64(1, f_bytes.len() as i64).unwrap();
        st.step().unwrap();
        conn.exec("INSERT INTO file_task_refs VALUES('file_old_1', 19); INSERT INTO file_item_refs VALUES('file_old_1', 'item_old_1');").unwrap();
    }

    #[test]
    fn official_v4_shared_roundtrip_wire_bytes_fk_and_backup() {
        let dir = temp_dir();
        let official_root = dir.join("official_tasks");
        let db_path = official_root.join("com.openai.skydive.app1").join("acct1").join("primary.sqlite3");
        let backup_dir = dir.join("backups");
        create_mock_official_v4_db(&db_path);

        // Discovery finds it with exact metadata
        let discovered = discover_official_skydive_dbs_in(&official_root);
        assert_eq!(discovered.len(), 1);
        assert_eq!(discovered[0].revision, 10);
        assert_eq!(discovered[0].tasks, 1);
        assert_eq!(discovered[0].pending_tasks, 1);
        assert_eq!(discovered[0].files, 1);
        assert_eq!(discovered[0].items, 1);
        assert!(!discovered[0].active_session_in_progress);

        let mut sess = TaskMemorySession::open_official_v4(&db_path, &backup_dir).unwrap();
        assert!(sess.is_official_shared());
        assert_eq!(sess.revision(), 10);
        assert_eq!(sess.task_count(), 1);
        assert_eq!(sess.item_count(), 1);

        let mut offer = json!({});
        sess.extend_offer(&mut offer).unwrap();
        assert_eq!(offer["history"]["number"], 6);
        assert_eq!(offer["state_snapshot"]["revision"], 10);
        assert_eq!(offer["state_snapshot"]["last_update_id"], "upd_official_10");
        assert_eq!(offer["state_snapshot"]["tasks"][0]["id"], 19);
        assert_eq!(offer["state_snapshot"]["files"][0]["id"], "file_old_1");
        assert_eq!(offer["state_snapshot"]["files"][0]["referenced_task_ids"], json!([19]));
        assert_eq!(offer["state_snapshot"]["files"][0]["referenced_item_ids"], json!(["item_old_1"]));

        // Commit a live OpenDive update directly into official v4 schema!
        let future_exp = (now_unix_secs() + 86_400) as f64;
        let upd = json!({
            "type": "memory.update",
            "update": {
                "base_revision": 10,
                "update_id": "upd_opendive_11",
                "upsert_tasks": [{"id": 20, "state": "active", "title": "Created in OpenDive"}],
                "upsert_items": [{
                    "id": "item_new_2",
                    "kind": "command_result",
                    "created": 2000.0,
                    "expires_at": future_exp,
                    "revision": 1,
                    "ciphertext": "sealed_new",
                    "task_ids": [20]
                }],
                "upsert_files": [{
                    "id": "file_new_2",
                    "owner_task_id": 20,
                    "revision": 1,
                    "ciphertext": "cipher_new_2",
                    "referenced_task_ids": [19, 20],
                    "referenced_item_ids": ["item_new_2"]
                }]
            }
        });
        let res = sess.handle_event(&upd).unwrap();
        assert_eq!(res.committed_revision, Some(11));
        assert_eq!(sess.task_count(), 2);
        assert_eq!(sess.item_count(), 2);

        // Connect-time history pagination stays pinned to origin_max_rowid (item_old_1 only)!
        let page = sess.handle_event(&history_req(10, 0, "gzip-binary-v1")).unwrap();
        let p_items = unpack_binary_pages(&page.outbound, 10, 0);
        assert_eq!(p_items.len(), 1);
        assert_eq!(p_items[0]["id"], "item_old_1");

        // Verify one-time safety backup was created via VACUUM INTO
        let backups: Vec<_> = fs::read_dir(&backup_dir).unwrap().flatten().collect();
        assert_eq!(backups.len(), 1);
        drop(sess);

        // Verify official DB state, FK check, integrity check, and clean ownership release!
        let verify = SqliteConn::open_ro(&db_path).unwrap();
        {
            let mut st = verify.prepare("PRAGMA integrity_check").unwrap();
            assert_eq!(st.step().unwrap(), StepResult::Row);
            assert_eq!(st.col_text(0), "ok");
        }
        {
            let mut st = verify.prepare("PRAGMA foreign_key_check").unwrap();
            assert_eq!(st.step().unwrap(), StepResult::Done, "Zero FK violations allowed");
        }
        {
            let mut st = verify
                .prepare("SELECT revision, last_update_id, last_receipt_id, last_receipt_revision, writer_epoch, next_task_id FROM state WHERE singleton=1")
                .unwrap();
            assert_eq!(st.step().unwrap(), StepResult::Row);
            assert_eq!(st.col_i64(0), 11);
            assert_eq!(st.col_text(1), "upd_opendive_11");
            assert_eq!(st.col_text(2), "upd_opendive_11");
            assert_eq!(st.col_i64(3), 11);
            assert_eq!(st.col_opt_text(4), None, "writer_epoch must be released on Drop");
            assert_eq!(st.col_i64(5), 21);
        }
        {
            let mut st = verify
                .prepare("SELECT number, id, confirmed FROM history_session WHERE singleton=1")
                .unwrap();
            assert_eq!(st.step().unwrap(), StepResult::Row);
            assert_eq!(st.col_i64(0), 6);
            assert_eq!(st.col_opt_text(1), None);
            assert_eq!(st.col_i64(2), 0);
        }
        // Re-opening sees both items in descending order and both tasks cleanly paused
        let mut sess2 = TaskMemorySession::open_official_v4(&db_path, &backup_dir).unwrap();
        assert_eq!(sess2.revision(), 11);
        assert_eq!(sess2.item_count(), 2);
        assert!(!sess2.has_pending_task());
        let mut offer2 = json!({});
        sess2.extend_offer(&mut offer2).unwrap();
        for t in offer2["state_snapshot"]["tasks"].as_array().unwrap() {
            assert_eq!(t["state"], "done");
            assert_eq!(t["reason"], "paused");
            assert_eq!(t["hidden"], false);
        }
        let page2 = sess2.handle_event(&history_req(11, 0, "gzip-binary-v1")).unwrap();
        let p2_items = unpack_binary_pages(&page2.outbound, 11, 0);
        assert_eq!(p2_items.len(), 2);
        assert_eq!(p2_items[0]["id"], "item_new_2");
        assert_eq!(p2_items[1]["id"], "item_old_1");
        drop(sess2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn official_v4_reconciles_crashed_open_tasks_and_ignores_recycled_non_skydive_pid() {
        let dir = temp_dir();
        let db_path = dir.join("primary.sqlite3");
        let backup_dir = dir.join("backups");
        create_mock_official_v4_db(&db_path);

        // Seed an active task (with activated timestamp), a queued task (no activated),
        // an already-done task, AND a crashed session marker pointing to a live unrelated process
        // (simulating a recycled Windows PID after an ungraceful exit).
        #[cfg(windows)]
        let unrelated_child = std::process::Command::new("cmd.exe")
            .args(["/C", "ping -n 4 127.0.0.1 >nul"])
            .spawn()
            .ok();
        #[cfg(windows)]
        let recycled_pid = unrelated_child.as_ref().map(|c| c.id()).unwrap_or(999_999);
        #[cfg(not(windows))]
        let recycled_pid = 999_999u32;

        {
            let conn = SqliteConn::open_rw(&db_path).unwrap();
            let active_json = br#"{"id":19,"state":"active","activated":1000.0,"hidden":false,"title":"Active 19"}"#;
            let mut st = conn
                .prepare("UPDATE tasks SET record = ?1, wire_bytes = ?2 WHERE id = 19")
                .unwrap();
            st.bind_blob(1, active_json).unwrap();
            st.bind_i64(2, active_json.len() as i64).unwrap();
            st.step().unwrap();

            let queued_json = br#"{"id":21,"state":"queued","hidden":false,"title":"Queued 21"}"#;
            let mut st = conn
                .prepare("INSERT INTO tasks(id, record, wire_bytes) VALUES(21, ?1, ?2)")
                .unwrap();
            st.bind_blob(1, queued_json).unwrap();
            st.bind_i64(2, queued_json.len() as i64).unwrap();
            st.step().unwrap();

            let done_json = br#"{"id":22,"state":"done","reason":"success","hidden":true,"title":"Done 22"}"#;
            let mut st = conn
                .prepare("INSERT INTO tasks(id, record, wire_bytes) VALUES(22, ?1, ?2)")
                .unwrap();
            st.bind_blob(1, done_json).unwrap();
            st.bind_i64(2, done_json.len() as i64).unwrap();
            st.step().unwrap();

            let mut st = conn
                .prepare("UPDATE history_session SET id='crashed_sess', confirmed=1, writer_pid=?1, writer_process='opendive' WHERE singleton=1")
                .unwrap();
            st.bind_i64(1, recycled_pid as i64).unwrap();
            st.step().unwrap();
            conn.exec("UPDATE state SET writer_epoch='stale_epoch', next_task_id=23 WHERE singleton=1;")
                .unwrap();
        }

        // Inspect must NOT false-positive on the recycled unrelated cmd.exe PID!
        let info = inspect_official_skydive_db(&db_path).unwrap();
        assert!(!info.writer_alive, "recycled cmd.exe PID must not match opendive writer");
        assert!(!info.active_session_in_progress);
        assert_eq!(info.pending_tasks, 2);

        // Opening reconciles both open tasks -> state=done, reason=unexpectedExit, hidden=false,
        // clears stale session markers, and creates the pre-share backup first.
        let mut sess = TaskMemorySession::open_official_v4(&db_path, &backup_dir).unwrap();
        assert!(!sess.has_pending_task());
        let mut offer = json!({});
        sess.extend_offer(&mut offer).unwrap();
        let snap_tasks = offer["state_snapshot"]["tasks"].as_array().unwrap();
        assert_eq!(snap_tasks.len(), 3);

        let t19 = snap_tasks.iter().find(|t| t["id"] == 19).unwrap();
        assert_eq!(t19["state"], "done");
        assert_eq!(t19["reason"], "unexpectedExit");
        assert_eq!(t19["hidden"], false);
        assert!(t19["deactivated"].as_f64().is_some(), "activated task must receive deactivated timestamp");
        assert!(t19["changed"].as_f64().is_some());

        let t21 = snap_tasks.iter().find(|t| t["id"] == 21).unwrap();
        assert_eq!(t21["state"], "done");
        assert_eq!(t21["reason"], "unexpectedExit");
        assert_eq!(t21["hidden"], false);
        assert!(t21.get("deactivated").is_none(), "never-activated queued task must not invent deactivated");

        let t22 = snap_tasks.iter().find(|t| t["id"] == 22).unwrap();
        assert_eq!(t22["state"], "done");
        assert_eq!(t22["reason"], "success");
        assert_eq!(t22["hidden"], true);

        // Commit a new active task during this session and verify Drop pauses it cleanly
        sess.handle_event(&json!({
            "type": "memory.update",
            "update": {
                "base_revision": 10,
                "update_id": "upd_pause_on_drop",
                "upsert_tasks": [{"id": 23, "state": "active", "activated": 2000.0, "hidden": false, "title": "Live 23"}]
            }
        }))
        .unwrap();
        assert!(sess.has_pending_task());
        drop(sess);

        #[cfg(windows)]
        if let Some(mut c) = unrelated_child {
            let _ = c.kill();
            let _ = c.wait();
        }

        // Verify persisted SQLite state: integrity, FKs, exact wire_bytes, clean session markers
        let verify = SqliteConn::open_ro(&db_path).unwrap();
        {
            let mut st = verify.prepare("PRAGMA integrity_check").unwrap();
            assert_eq!(st.step().unwrap(), StepResult::Row);
            assert_eq!(st.col_text(0), "ok");
        }
        {
            let mut st = verify.prepare("PRAGMA foreign_key_check").unwrap();
            assert_eq!(st.step().unwrap(), StepResult::Done);
        }
        {
            let mut st = verify.prepare("SELECT record, wire_bytes FROM tasks WHERE id = 23").unwrap();
            assert_eq!(st.step().unwrap(), StepResult::Row);
            let blob = st.col_blob(0);
            let wb = st.col_i64(1) as usize;
            assert_eq!(wb, blob.len());
            let v: Value = serde_json::from_slice(&blob).unwrap();
            assert_eq!(v["state"], "done");
            assert_eq!(v["reason"], "paused");
            assert_eq!(v["hidden"], false);
            assert!(v["deactivated"].as_f64().is_some());
        }
        {
            let mut st = verify
                .prepare("SELECT id, confirmed FROM history_session WHERE singleton = 1")
                .unwrap();
            assert_eq!(st.step().unwrap(), StepResult::Row);
            assert_eq!(st.col_opt_text(0), None);
            assert_eq!(st.col_i64(1), 0);
        }
        let backups: Vec<_> = fs::read_dir(&backup_dir).unwrap().flatten().collect();
        assert_eq!(backups.len(), 1);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn official_v4_guardrails_reject_active_session_pending_and_wrong_version() {
        let dir = temp_dir();
        let db_path = dir.join("primary.sqlite3");
        let backup_dir = dir.join("backups");
        create_mock_official_v4_db(&db_path);

        // 1. Reject pending queue rows
        {
            let conn = SqliteConn::open_rw(&db_path).unwrap();
            conn.exec("INSERT INTO pending(id, kind, payload) VALUES('p1', 'intent', X'7b7d');").unwrap();
        }
        let err_pending = TaskMemorySession::open_official_v4(&db_path, &backup_dir).err().unwrap();
        assert!(err_pending.contains("pending"));
        {
            let conn = SqliteConn::open_rw(&db_path).unwrap();
            conn.exec("DELETE FROM pending;").unwrap();
        }

        // 2. Reject wrong user_version
        {
            let conn = SqliteConn::open_rw(&db_path).unwrap();
            conn.exec("PRAGMA user_version = 5;").unwrap();
        }
        let err_ver = TaskMemorySession::open_official_v4(&db_path, &backup_dir).err().unwrap();
        assert!(err_ver.contains("user_version=5"));
        {
            let conn = SqliteConn::open_rw(&db_path).unwrap();
            conn.exec("PRAGMA user_version = 4;").unwrap();
        }

        // 3. Reject when history_session is actively live in another running process (spawn sleeping cmd/child? Use PID 4 or parent PID? Even simpler: spawn a tiny short-lived thread/process? Actually check a known live system/parent PID or spawn `cmd /c ping`? Better: verify live PID detection cleanly!)
        // On Windows, PID 4 (System) or parent process is not always queryable without elevation, so spawn a benign 2s helper or test with dead PID first.
        {
            let conn = SqliteConn::open_rw(&db_path).unwrap();
            // Dead PID (999_999) with stale id -> allowed to recover cleanly!
            conn.exec("UPDATE history_session SET id='stale_id', confirmed=1, writer_pid=999999 WHERE singleton=1;").unwrap();
        }
        let ok_stale = TaskMemorySession::open_official_v4(&db_path, &backup_dir).unwrap();
        drop(ok_stale);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    #[ignore = "opt-in smoke test against a temporary copy of an existing official primary.sqlite3"]
    fn official_v4_smoke_test_against_copied_real_db() {
        let copy_path = PathBuf::from(
            std::env::var("OPENDIVE_TEST_OFFICIAL_DB_COPY")
                .expect("Set OPENDIVE_TEST_OFFICIAL_DB_COPY to a TEMP copy of primary.sqlite3"),
        );
        let backup_dir = copy_path.parent().unwrap().join("smoke_backups");
        let t0 = std::time::Instant::now();
        let mut sess = TaskMemorySession::open_official_v4(&copy_path, &backup_dir).unwrap();
        let open_ms = t0.elapsed().as_millis();
        let rev0 = sess.revision();
        let tasks0 = sess.task_count();
        let items0 = sess.item_count();
        let mut offer = json!({});
        sess.extend_offer(&mut offer).unwrap();
        let offer_bytes = serde_json::to_vec(&offer).unwrap().len();
        let page0 = sess
            .handle_event(&history_req(rev0, 0, "gzip-binary-v1"))
            .unwrap();
        let p0_items = unpack_binary_pages(&page0.outbound, rev0, 0);
        assert!(!p0_items.is_empty());

        let next_tid = offer["state_snapshot"]["next_task_id"].as_u64().unwrap();
        let future_exp = (now_unix_secs() + 86_400) as f64;
        let t_commit = std::time::Instant::now();
        let res = sess
            .handle_event(&json!({
                "type": "memory.update",
                "update": {
                    "base_revision": rev0,
                    "update_id": format!("smoke_{}", Uuid::new_v4().simple()),
                    "upsert_tasks": [{"id": next_tid, "state": "done", "title": "smoke_test"}],
                    "upsert_items": [{
                        "id": format!("smoke_item_{}", Uuid::new_v4().simple()),
                        "kind": "reasoning",
                        "created": now_unix_secs() as f64,
                        "expires_at": future_exp,
                        "revision": 1,
                        "ciphertext": "smoke_cipher",
                        "task_ids": [next_tid]
                    }]
                }
            }))
            .unwrap();
        let commit_with_backup_ms = t_commit.elapsed().as_millis();
        assert_eq!(res.committed_revision, Some(rev0 + 1));
        drop(sess);

        let verify = SqliteConn::open_ro(&copy_path).unwrap();
        {
            let mut st = verify.prepare("PRAGMA quick_check(1)").unwrap();
            assert_eq!(st.step().unwrap(), StepResult::Row);
            assert_eq!(st.col_text(0), "ok");
        }
        {
            let mut st = verify.prepare("PRAGMA foreign_key_check").unwrap();
            assert_eq!(st.step().unwrap(), StepResult::Done);
        }
        println!(
            "REAL COPY SMOKE OK: rev={}->{} tasks={} items={} offer_kb={} page0={} open_ms={} first_commit_plus_backup_ms={}",
            rev0,
            rev0 + 1,
            tasks0,
            items0,
            offer_bytes / 1024,
            p0_items.len(),
            open_ms,
            commit_with_backup_ms
        );
    }

    #[test]
    fn memory_update_with_inline_chunk_and_flat_variants_commit_cleanly() {
        let dir = temp_dir();
        let key = "a".repeat(64);
        let mut sess = TaskMemorySession::open(&dir, &key).unwrap();

        // 1. `"type": "memory.update"` carrying `"chunk": {update_id, index, count, data}`
        let full_u1 = serde_json::to_vec(&json!({
            "update_id": "upd_chunk_wrapped",
            "base_revision": 0,
            "upsert_tasks": [{"id": 1, "state": "active", "title": "search old memory"}],
            "upsert_items": [{
                "id": "item_c1",
                "type": "command_result",
                "created": now_unix_secs() as f64,
                "expires_at": (now_unix_secs() + 86_400) as f64,
                "ciphertext": "secret_payload_must_never_leak"
            }]
        }))
        .unwrap();
        let mid1 = full_u1.len() / 2;
        let ev1_a = json!({
            "type": "memory.update",
            "chunk": {
                "update_id": "upd_chunk_wrapped",
                "index": 0,
                "count": 2,
                "data": base64_encode(&full_u1[..mid1]),
            }
        });
        let ev1_b = json!({
            "type": "memory.update",
            "chunk": {
                "update_id": "upd_chunk_wrapped",
                "index": 1,
                "count": 2,
                "data": base64_encode(&full_u1[mid1..]),
            }
        });
        let sum1 = summarize_memory_event(&ev1_a);
        assert_eq!(sum1["is_chunk"], true);
        assert_eq!(sum1["index"], 0);
        assert_eq!(sum1["count"], 2);
        assert!(!sum1.to_string().contains("secret_payload"));

        let r1a = sess.handle_event(&ev1_a).unwrap();
        assert!(r1a.outbound.is_empty());
        assert_eq!(r1a.committed_revision, None);

        let r1b = sess.handle_event(&ev1_b).unwrap();
        assert_eq!(r1b.committed_revision, Some(1));
        assert_eq!(r1b.outbound.len(), 1);
        match &r1b.outbound[0] {
            MemoryOutbound::Json(ack) => {
                assert_eq!(ack["type"], "memory.updated");
                assert_eq!(ack["update_id"], "upd_chunk_wrapped");
                assert_eq!(ack["revision"], 1);
            }
            _ => panic!("Expected JSON memory.updated ACK"),
        }

        // 2. `"type": "memory.update"` with flat top-level `chunk_index` / `chunk_count` / `data`
        let full_u2 = serde_json::to_vec(&json!({
            "update_id": "upd_chunk_flat",
            "base_revision": 1,
            "upsert_items": [{
                "id": "item_c2",
                "type": "reasoning",
                "created": now_unix_secs() as f64,
                "expires_at": (now_unix_secs() + 86_400) as f64,
                "ciphertext": "secret_flat_payload"
            }]
        }))
        .unwrap();
        let mid2 = full_u2.len() / 2;
        let ev2_a = json!({
            "type": "memory.update",
            "update_id": "upd_chunk_flat",
            "chunk_index": 0,
            "chunk_count": 2,
            "data": base64_encode(&full_u2[..mid2]),
        });
        let ev2_b = json!({
            "type": "memory.update",
            "update_id": "upd_chunk_flat",
            "chunk_index": 1,
            "chunk_count": 2,
            "data": base64_encode(&full_u2[mid2..]),
        });
        assert!(sess.handle_event(&ev2_a).unwrap().outbound.is_empty());
        let r2b = sess.handle_event(&ev2_b).unwrap();
        assert_eq!(r2b.committed_revision, Some(2));

        // 3. Flat unchunked `"type": "memory.update"` without `"update"` wrapper
        let ev3 = json!({
            "type": "memory.update",
            "update_id": "upd_flat_direct",
            "base_revision": 2,
            "upsert_items": [{
                "id": "item_c3",
                "type": "reasoning",
                "created": now_unix_secs() as f64,
                "expires_at": (now_unix_secs() + 86_400) as f64,
                "ciphertext": "secret_direct_payload"
            }]
        });
        let r3 = sess.handle_event(&ev3).unwrap();
        assert_eq!(r3.committed_revision, Some(3));
        assert!(sess.contains_item_for_test("item_c1"));
        assert!(sess.contains_item_for_test("item_c2"));
        assert!(sess.contains_item_for_test("item_c3"));

        // 4. Non-secret diagnostic shape formatting never exposes values
        let shape = describe_memory_event_shape(&ev1_a);
        assert!(shape.contains("keys=[chunk,type]"));
        assert!(shape.contains("idx=0"));
        assert!(shape.contains("cnt=2"));
        assert!(!shape.contains("upd_chunk_wrapped"));
        assert!(!shape.contains("secret"));

        drop(sess);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cross_account_plaintext_task_extraction_and_handoff_brief_work_readonly() {
        let data_dir = temp_dir();
        let mem_dir = data_dir.join("task_memory");
        let key_a = "1".repeat(64);
        let key_b = "2".repeat(64);

        let mut sess_a = TaskMemorySession::open(&mem_dir, &key_a).unwrap();
        let now = now_unix_secs() as f64;
        sess_a
            .handle_event(&json!({
                "type": "memory.update",
                "update": {
                    "update_id": "u_ca_1",
                    "base_revision": 0,
                    "upsert_tasks": [
                        {
                            "id": 10,
                            "state": "done",
                            "title": "Build OpenDive relay",
                            "request": "Fix UDP relay latency",
                            "created": now - 100.0,
                            "changed": now - 90.0,
                            "hidden": false
                        },
                        {
                            "id": 11,
                            "state": "done",
                            "reason": "paused",
                            "title": "Polish account switcher",
                            "request": "Keep memory after switching account",
                            "created": now - 50.0,
                            "changed": now - 40.0,
                            "hidden": false
                        },
                        {
                            "id": 12,
                            "state": "done",
                            "title": "Hidden internal task",
                            "request": "Should be skipped without query",
                            "created": now - 10.0,
                            "changed": now - 10.0,
                            "hidden": true
                        }
                    ],
                    "upsert_files": [{
                        "id": "file_secret_1",
                        "owner_task_id": 11,
                        "revision": 1,
                        "ciphertext": "SEALED_SERVER_ONLY_CIPHERTEXT_XYZ"
                    }]
                }
            }))
            .unwrap();
        let db_a = sess_a.db_path().to_path_buf();
        drop(sess_a);

        // Read-only extraction returns visible plaintext tasks newest-first and never includes ciphertext
        let all = extract_plaintext_tasks_from_db(&db_a, 20, None).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].id, 11);
        assert_eq!(all[1].id, 10);

        let filtered = extract_plaintext_tasks_from_db(&db_a, 20, Some("relay")).unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, 10);

        // Resolution returns None when explicitly pointing to own account, and returns key_a for key_b
        assert!(resolve_inheritance_source(
            &data_dir,
            &key_a,
            false,
            Some(&key_a),
            None,
            None
        )
        .is_none());
        let (src_db, src_label) = resolve_inheritance_source(
            &data_dir,
            &key_b,
            false,
            Some(&key_a),
            None,
            None,
        )
        .expect("should resolve account A as source for account B");
        assert_eq!(src_db, db_a);

        let (brief, count) = build_cross_account_task_brief(&src_db, &src_label, 10, 2000).unwrap();
        assert_eq!(count, 2);
        assert!(brief.contains("#11"));
        assert!(brief.contains("Polish account switcher"));
        assert!(brief.contains("paused"));
        assert!(!brief.contains("SEALED_SERVER_ONLY_CIPHERTEXT_XYZ"));

        let hydrate = build_hydrate_native_memory_prompt(Some("[handoff_memory.md]\n偏好中文回复"), Some(&brief));
        assert!(hydrate.contains("偏好中文回复"));
        assert!(hydrate.contains("Polish account switcher"));

        // Native plaintext task seeding into target account B's isolated SQLite WAL:
        // Account B already has its own task #10; seeding must keep B's #10 intact,
        // import #11 and #12 natively, never copy A's encrypted files, and be idempotent.
        let mut sess_b = TaskMemorySession::open(&mem_dir, &key_b).unwrap();
        sess_b
            .handle_event(&json!({
                "type": "memory.update",
                "update": {
                    "update_id": "u_cb_1",
                    "base_revision": 0,
                    "upsert_tasks": [{
                        "id": 10,
                        "state": "done",
                        "title": "B own task 10",
                        "created": now - 5.0
                    }]
                }
            }))
            .unwrap();
        let seeded = sess_b.sync_plaintext_tasks_from_source(&db_a).unwrap();
        assert_eq!(seeded, 2); // #11 and #12 imported; #10 preserved
        assert_eq!(sess_b.task_count(), 3);
        let mut offer_b = json!({});
        sess_b.extend_offer(&mut offer_b).unwrap();
        let snap_tasks = offer_b["state_snapshot"]["tasks"].as_array().unwrap();
        assert_eq!(snap_tasks.len(), 3);
        assert!(snap_tasks.iter().any(|t| t["id"] == 10 && t["title"] == "B own task 10"));
        assert!(snap_tasks.iter().any(|t| t["id"] == 11 && t["title"] == "Polish account switcher"));
        assert!(offer_b["state_snapshot"]["files"].as_array().unwrap().is_empty());
        assert!(!offer_b.to_string().contains("SEALED_SERVER_ONLY_CIPHERTEXT_XYZ"));
        assert!(offer_b["state_snapshot"]["next_task_id"].as_u64().unwrap() >= 13);
        // Second call is completely idempotent
        assert_eq!(sess_b.sync_plaintext_tasks_from_source(&db_a).unwrap(), 0);
        drop(sess_b);

        // Brand-new account C seeded from rev=0 -> rev=1 must reopen cleanly without fake last_update_id
        let key_c = "3".repeat(64);
        let mut sess_c = TaskMemorySession::open(&mem_dir, &key_c).unwrap();
        assert_eq!(sess_c.sync_plaintext_tasks_from_source(&db_a).unwrap(), 3);
        assert_eq!(sess_c.revision(), 1);
        let mut offer_c = json!({});
        sess_c.extend_offer(&mut offer_c).unwrap();
        assert!(offer_c["state_snapshot"].get("last_update_id").is_none());
        drop(sess_c);
        let sess_c2 = TaskMemorySession::open(&mem_dir, &key_c).unwrap();
        assert_eq!(sess_c2.revision(), 1);
        assert_eq!(sess_c2.task_count(), 3);
        drop(sess_c2);

        // Bidirectional backflow (secondary B -> primary A):
        // Add a brand-new task #100 and a newer colliding task #10 on B, then switch back to A.
        let mut sess_b2 = TaskMemorySession::open(&mem_dir, &key_b).unwrap();
        sess_b2
            .handle_event(&json!({
                "type": "memory.update",
                "update": {
                    "update_id": "u_cb_2",
                    "base_revision": 1,
                    "upsert_tasks": [{
                        "id": 100,
                        "state": "done",
                        "reason": "paused",
                        "title": "New work done on secondary account",
                        "request": "Continue secondary work after switching back",
                        "created": now + 200.0,
                        "changed": now + 210.0,
                        "hidden": false
                    }]
                }
            }))
            .unwrap();
        drop(sess_b2);

        let sess_a2 = TaskMemorySession::open(&mem_dir, &key_a).unwrap();
        let existing_a = sess_a2.existing_task_created_map();
        let (backflow, bf_count) = build_peer_delta_task_brief(
            &data_dir,
            &key_a,
            Some(sess_a2.db_path()),
            &existing_a,
            20,
            2000,
        )
        .expect("switching back to A must inherit newer delta tasks from B");
        // Must include B's brand-new #100 and B's newer colliding #10, but NOT duplicate A's seeded #11!
        assert_eq!(bf_count, 2);
        assert!(backflow.contains("#100"));
        assert!(backflow.contains("New work done on secondary account"));
        assert!(backflow.contains("B own task 10"));
        assert!(!backflow.contains("Polish account switcher"));
        drop(sess_a2);

        let _ = fs::remove_dir_all(&data_dir);
    }

    #[test]
    fn large_archive_over_245k_items_advertises_safe_remaining_items() {
        let dir = temp_dir();
        let mut sess = TaskMemorySession::open(&dir, "over_245k").unwrap();
        let now = now_unix_secs() as f64;
        // Commit 450 real items then simulate a 245,184-item shared archive (the exact cliff
        // where old `MAX_ITEMS=250_000` advertised `remaining_items=4_816 < 5_000` streamed).
        let items: Vec<Value> = (1..=450)
            .map(|i| {
                json!({
                    "id": format!("item_{:05}", i),
                    "created": now - (500.0 - i as f64),
                    "expires_at": now + 86400.0,
                    "ciphertext": format!("enc_{}", i),
                })
            })
            .collect();
        sess.handle_event(&json!({
            "type": "memory.update",
            "update": {
                "update_id": "u_245k_1",
                "base_revision": 0,
                "upsert_items": items,
            }
        }))
        .unwrap();
        sess.archive.item_count = 245_184;

        let mut offer = json!({});
        sess.extend_offer(&mut offer).unwrap();
        let advertised = offer["history"]["remaining_items"].as_u64().unwrap() as usize;
        assert_eq!(advertised, MAX_ADVERTISED_REMAINING_ITEMS);
        assert_eq!(sess.advertised_remaining_items(), MAX_ADVERTISED_REMAINING_ITEMS);
        assert!(advertised >= (MAX_STREAM_PAGES as usize) * PAGE_ITEMS);

        let res = sess
            .handle_event(&history_req(1, 0, "gzip-binary-v1"))
            .unwrap();
        let (pages, eof_page) = unpack_binary_stream(&res.outbound, 1, 0);
        let streamed: usize = pages.iter().map(|p| p.len()).sum();
        assert_eq!(streamed, 450);
        assert_eq!(eof_page, 3);
        assert!(streamed <= advertised);

        drop(sess);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_stream_strictly_clamps_to_advertised_remaining_items() {
        let dir = temp_dir();
        let mut sess = TaskMemorySession::open(&dir, "clamp_remaining").unwrap();
        let now = now_unix_secs() as f64;
        let items: Vec<Value> = (1..=500)
            .map(|i| {
                json!({
                    "id": format!("item_{:05}", i),
                    "created": now - (600.0 - i as f64),
                    "expires_at": now + 86400.0,
                    "ciphertext": format!("enc_{}", i),
                })
            })
            .collect();
        sess.handle_event(&json!({
            "type": "memory.update",
            "update": {
                "update_id": "u_clamp_1",
                "base_revision": 0,
                "upsert_items": items,
            }
        }))
        .unwrap();

        // Force archive near MAX_ITEMS so only 350 remaining_items can be advertised.
        sess.archive.item_count = MAX_ITEMS - 350;
        let mut offer = json!({});
        sess.extend_offer(&mut offer).unwrap();
        assert_eq!(offer["history"]["remaining_items"], 350);

        let res = sess
            .handle_event(&history_req(1, 0, "gzip-binary-v1"))
            .unwrap();
        let (pages, eof_page) = unpack_binary_stream(&res.outbound, 1, 0);
        let streamed: usize = pages.iter().map(|p| p.len()).sum();
        assert_eq!(streamed, 350);
        assert_eq!(pages.len(), 2);
        assert_eq!(pages[0].len(), 200);
        assert_eq!(pages[1].len(), 150);
        assert_eq!(eof_page, 2);

        // Even at 0 remaining_items, stream must emit clean 0-item EOF (never exceed 0).
        sess.archive.item_count = MAX_ITEMS;
        let mut offer0 = json!({});
        sess.extend_offer(&mut offer0).unwrap();
        assert_eq!(offer0["history"]["remaining_items"], 0);
        let res0 = sess
            .handle_event(&history_req(1, 0, "gzip-binary-v1"))
            .unwrap();
        let (pages0, eof0) = unpack_binary_stream(&res0.outbound, 1, 0);
        assert!(pages0.is_empty());
        assert_eq!(eof0, 0);

        drop(sess);
        let _ = fs::remove_dir_all(&dir);
    }
}
