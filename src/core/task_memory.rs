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
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const CHUNK_BYTES: usize = 32 * 1024;
const PAGE_ITEMS: usize = 200;
const MAX_LEGACY_JSON_BYTES: usize = 32 << 20;
const MAX_SNAPSHOT_BYTES: usize = 7 << 20;
const MAX_OFFER_BYTES: usize = 8 << 20;
/// Official Skydive routinely stores 1,000+ tasks and 140,000+ history items in SQLite WAL.
/// 250,000 provides generous headroom, and excess/expired items are pruned automatically
/// rather than failing live commits.
const MAX_ITEMS: usize = 250_000;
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
            let u = &event["update"];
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
            json!({
                "type": "memory.update",
                "memory_redacted": true,
                "base_revision": u.get("base_revision").and_then(|v| v.as_u64()),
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
            })
        }
        "memory.update.chunk" => {
            let c = &event["chunk"];
            json!({
                "type": "memory.update.chunk",
                "memory_redacted": true,
                "index": c.get("index").and_then(|v| v.as_u64()),
                "count": c.get("count").and_then(|v| v.as_u64()),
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

struct ValidatedDelta {
    delete_task_ids: Vec<u64>,
    upsert_tasks: Vec<(u64, Value, String)>,
    delete_file_ids: Vec<String>,
    upsert_files: Vec<(String, Value, String)>,
    delete_item_ids: Vec<String>,
    upsert_items: Vec<(String, f64, f64, String)>,
    next_task_id: Option<u64>,
    last_item_sequence: Option<u64>,
    task_deltas: Vec<TaskMirrorDelta>,
    snapshot_changed: bool,
}

/// Stateful per-session Client-Side Memory handler backed by `%APPDATA%\OpenDive\task_memory\<key>.sqlite3` (WAL mode).
pub struct TaskMemorySession {
    _lock: ArchiveLock,
    db_path: PathBuf,
    conn: Option<SqliteConn>,
    archive: ArchiveState,
    /// Revision at connect time so `memory.history.request` pages stay stable across live commits.
    origin_revision: u64,
    parts: Option<PendingChunks>,
    pending_request: Option<Value>,
    draft: Option<String>,
    pinned_rev: Option<u64>,
    pinned_query_max_rev: u64,
    page_time: u64,
}

impl Drop for TaskMemorySession {
    fn drop(&mut self) {
        if let Some(ref conn) = self.conn {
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
            snap["last_update_id"] = json!(last.id);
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
            delta.upsert_files.push((fid.to_owned(), entry.clone(), encoded));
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
            let created = entry["created"].as_f64().unwrap_or(0.0);
            let expires_at = entry["expires_at"].as_f64().unwrap_or(0.0);
            let encoded = serde_json::to_string(entry)
                .map_err(|e| format!("Failed serializing item {}: {}", iid, e))?;
            delta
                .upsert_items
                .push((iid.to_owned(), created, expires_at, encoded));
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
        for (fid, val, _) in &delta.upsert_files {
            let prev = self.files.insert(fid.clone(), val.clone());
            rb.files.push((fid.clone(), prev));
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
        // WebRTC connection while preserving `revision`, `next_task_id`, `tasks` (including
        // queued/paused work), `files`, `items`, and `last_update_id` in `state_snapshot`.
        // Reusing an old `history.id` with `resume: true` across separate connections causes
        // OpenAI's Skydive server to stall silently after page 0 (verified in live sessions).
        if archive.revision > 0 {
            archive.id = Uuid::new_v4().to_string();
            archive.last_item_sequence = None;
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
            archive,
            origin_revision,
            parts: None,
            pending_request: None,
            draft: None,
            pinned_rev: None,
            pinned_query_max_rev: origin_revision,
            page_time: now_unix_secs(),
        })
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

    /// Consumes a deferred reconnect prompt (sent via `input.text.append` after the first history page).
    pub fn take_draft(&mut self) -> Option<String> {
        self.draft.take()
    }

    /// Attaches `history` and `state_snapshot` to the offer's `session` object, adds
    /// `submission_id` to initial user messages, and defers reconnect prompts when `revision > 0`.
    pub fn extend_offer(&mut self, session: &mut Value) -> Result<(), String> {
        let resume = self.is_resuming();
        let remaining = MAX_ITEMS.saturating_sub(self.archive.item_count);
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
                if self.parts.is_some() {
                    return Err("Received memory.update while chunked update is incomplete".to_string());
                }
                event["update"].clone()
            }
            "memory.update.chunk" => match self.assemble_chunk(&event["chunk"])? {
                Some(v) => v,
                None => return Ok(MemoryHandleResult::default()),
            },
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
            let persist_res = (|| -> Result<usize, String> {
                let conn = self.ensure_conn()?;
                apply_sqlite_delta(conn, &delta, &commit_rec, &meta_snapshot)
            })();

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
        let id = req_str(c, "update_id")?;
        let index = req_u64(c, "index")?;
        let count = req_u64(c, "count")?;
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
        let b64 = c["data"]
            .as_str()
            .filter(|s| s.len() <= 65536)
            .ok_or_else(|| "Invalid memory chunk base64 data".to_string())?;
        let decoded = base64_decode(b64)?;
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

        let json_bytes = if let Some(ref conn) = self.conn {
            let offset = (page as i64).saturating_mul(PAGE_ITEMS as i64);
            let mut st = conn.prepare(
                "SELECT record FROM history_items \
                 WHERE revision <= ?1 AND (expires_at <= 0.0 OR expires_at > ?2) \
                 ORDER BY created DESC, id DESC \
                 LIMIT ?3 OFFSET ?4",
            )?;
            st.bind_i64(1, self.pinned_query_max_rev as i64)?;
            st.bind_f64(2, self.page_time as f64)?;
            st.bind_i64(3, PAGE_ITEMS as i64)?;
            st.bind_i64(4, offset)?;
            let mut out = Vec::with_capacity(4096);
            out.push(b'[');
            let mut first = true;
            while st.step()? == StepResult::Row {
                if !first {
                    out.push(b',');
                }
                first = false;
                let rec = st.col_text(0);
                out.extend_from_slice(rec.as_bytes());
            }
            out.push(b']');
            out
        } else {
            b"[]".to_vec()
        };

        let mut out = Vec::new();
        match req["stream"].as_str() {
            Some("gzip-binary-v1") => {
                let gz = gzip_encode_stored(&json_bytes);
                let count = gz.len().div_ceil(CHUNK_BYTES).max(1) as u32;
                for (i, chunk) in gz.chunks(CHUNK_BYTES).enumerate() {
                    let mut frame = Vec::with_capacity(24 + chunk.len());
                    frame.extend_from_slice(&rev.to_be_bytes());
                    frame.extend_from_slice(&page.to_be_bytes());
                    frame.extend_from_slice(&(i as u32).to_be_bytes());
                    frame.extend_from_slice(&count.to_be_bytes());
                    frame.extend_from_slice(chunk);
                    out.push(MemoryOutbound::Binary(frame));
                }
            }
            None | Some("json") => {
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
            for (fid, _, encoded) in &delta.upsert_files {
                st.reset()?;
                st.bind_text(1, fid)?;
                st.bind_text(2, encoded)?;
                st.bind_i64(3, encoded.len() as i64)?;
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
            for (iid, created, expires_at, encoded) in &delta.upsert_items {
                exists_st.reset()?;
                exists_st.bind_text(1, iid)?;
                let existed = exists_st.step()? == StepResult::Row;

                up_st.reset()?;
                up_st.bind_text(1, iid)?;
                up_st.bind_f64(2, *created)?;
                up_st.bind_f64(3, *expires_at)?;
                up_st.bind_i64(4, meta.4 as i64)?;
                up_st.bind_text(5, encoded)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        std::env::temp_dir().join(format!("opendive_task_mem_{}", Uuid::new_v4().simple()))
    }

    /// Minimal RFC 1952 + RFC 1951 stored-block decoder for verifying our encoder in tests.
    fn gzip_decode_stored(gz: &[u8]) -> Result<Vec<u8>, String> {
        if gz.len() < 18 || gz[0] != 0x1f || gz[1] != 0x8b || gz[2] != 0x08 {
            return Err("Bad gzip header".to_string());
        }
        let mut pos = 10usize;
        let mut out = Vec::new();
        loop {
            if pos + 5 > gz.len() - 8 {
                return Err("Truncated deflate block".to_string());
            }
            let hdr = gz[pos];
            pos += 1;
            let bfinal = (hdr & 1) != 0;
            let btype = (hdr >> 1) & 0x3;
            if btype != 0 {
                return Err("Non-stored block".to_string());
            }
            let len = u16::from_le_bytes([gz[pos], gz[pos + 1]]) as usize;
            let nlen = u16::from_le_bytes([gz[pos + 2], gz[pos + 3]]);
            pos += 4;
            if (len as u16) != !nlen {
                return Err("Invalid stored block LEN/NLEN".to_string());
            }
            if pos + len > gz.len() - 8 {
                return Err("Truncated block body".to_string());
            }
            out.extend_from_slice(&gz[pos..pos + len]);
            pos += len;
            if bfinal {
                break;
            }
        }
        if pos + 8 != gz.len() {
            return Err("Trailing bytes before gzip trailer".to_string());
        }
        let crc = u32::from_le_bytes(gz[pos..pos + 4].try_into().unwrap());
        let isize_val = u32::from_le_bytes(gz[pos + 4..pos + 8].try_into().unwrap());
        if crc != crc32_ieee(&out) {
            return Err("CRC32 mismatch".to_string());
        }
        if isize_val != (out.len() as u32) {
            return Err("ISIZE mismatch".to_string());
        }
        Ok(out)
    }

    fn unpack_binary_pages(outbound: &[MemoryOutbound], rev: u64, page: u64) -> Vec<Value> {
        let mut gz = Vec::new();
        let total = outbound.len() as u32;
        for (idx, item) in outbound.iter().enumerate() {
            let MemoryOutbound::Binary(frame) = item else {
                panic!("Expected binary frame");
            };
            assert!(frame.len() <= CHUNK_BYTES + 24);
            assert_eq!(&frame[0..8], &rev.to_be_bytes());
            assert_eq!(&frame[8..16], &page.to_be_bytes());
            assert_eq!(&frame[16..20], &(idx as u32).to_be_bytes());
            assert_eq!(&frame[20..24], &total.to_be_bytes());
            gz.extend_from_slice(&frame[24..]);
        }
        let raw = gzip_decode_stored(&gz).expect("valid gzip stream");
        serde_json::from_slice(&raw).expect("valid JSON array")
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
            assert_eq!(gzip_decode_stored(&gz).unwrap(), sample);
        }
        // Standard RFC 1952 test vector: CRC32("123456789") == 0xCBF43926
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);

        // Multi-block (>65535 bytes) stored DEFLATE stream
        let big: Vec<u8> = (0..140_000u32).map(|i| (i % 251) as u8).collect();
        let gz = gzip_encode_stored(&big);
        assert_eq!(gzip_decode_stored(&gz).unwrap(), big);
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
        assert_eq!(offer["history"]["remaining_items"], MAX_ITEMS);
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

        // Reconnect while task 7 is still active/queued -> fresh history stream while preserving snapshot
        let mut sess2 = TaskMemorySession::open(&dir, &key).unwrap();
        let mut offer2 = json!({});
        sess2.extend_offer(&mut offer2).unwrap();
        assert_ne!(offer2["history"]["id"], orig_history_id);
        assert_eq!(offer2["history"]["number"], 2);
        assert_eq!(offer2["history"]["resume"], false);
        assert!(offer2["history"].get("last_item_sequence").is_none());
        assert!(sess2.has_pending_task());
        assert_eq!(offer2["state_snapshot"]["revision"], 1);
        assert_eq!(offer2["state_snapshot"]["last_update_id"], "upd_1");
        assert_eq!(offer2["state_snapshot"]["next_task_id"], 8);
        assert_eq!(offer2["state_snapshot"]["tasks"][0]["id"], 7);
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
    fn history_page_orders_created_desc_id_desc_matching_official_skydive() {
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
        let items = unpack_binary_pages(&res.outbound, 1, 0);
        let ids: Vec<&str> = items
            .iter()
            .map(|v| v["id"].as_str().unwrap_or_default())
            .collect();
        assert_eq!(ids, vec!["item000003", "item000002", "item000001", "item000000"]);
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
        assert_eq!(offer["history"]["remaining_items"], MAX_ITEMS - 2500);

        let p0 = sess2.handle_event(&history_req(25, 0, "gzip-binary-v1")).unwrap();
        let p0_items = unpack_binary_pages(&p0.outbound, 25, 0);
        assert_eq!(p0_items.len(), 200);
        assert_eq!(p0_items[0]["id"], "item_002500");
        assert_eq!(p0_items[199]["id"], "item_002301");

        let p12 = sess2.handle_event(&history_req(25, 12, "gzip-binary-v1")).unwrap();
        let p12_items = unpack_binary_pages(&p12.outbound, 25, 12);
        assert_eq!(p12_items.len(), 100);
        assert_eq!(p12_items[0]["id"], "item_000100");
        assert_eq!(p12_items[99]["id"], "item_000001");

        drop(sess2);
        let _ = fs::remove_dir_all(dir);
    }
}
