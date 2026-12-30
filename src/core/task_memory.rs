//! Official Skydive Native Client-Side Memory Protocol implementation.
//!
//! Wire protocol framing, commit ordering, and reconnect semantics follow the
//! MIT-licensed protocol specifications documented by `colonelpanic8/freefall`
//! (`docs/protocol.md`, `src/task_memory.rs`) and `INotSleep/ripcord`
//! (`docs/PROTOCOL.md` §5 Client-Side Memory).
//!
//! Security & privacy invariants:
//! - Never interpret sealed/encrypted fields (`ciphertext`) or synthesize local
//!   commands from archived records.
//! - Each authenticated account identity uses an isolated SHA-256 namespace under
//!   `%APPDATA%\OpenDive\task_memory\<key>.json`.
//! - Archive mutations are validated against `base_revision`, bounded in size,
//!   and persisted atomically before sending `memory.updated`.
//! - Attachment requests always reply with `memory.attachment.unavailable` and
//!   never read local filesystem paths named by remote IDs.
//! - Zero external crate additions: uses `ring` for SHA-256 and self-contained
//!   RFC 4648 base64 + RFC 1952 gzip (stored DEFLATE blocks + IEEE CRC-32).

use crate::core::auth::{decode_jwt_claims, CodexAuth};
use ring::digest::{digest, SHA256};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const CHUNK_BYTES: usize = 32 * 1024;
const PAGE_ITEMS: usize = 200;
const MAX_STORE_BYTES: usize = 32 << 20;
const MAX_SNAPSHOT_BYTES: usize = 7 << 20;
const MAX_OFFER_BYTES: usize = 8 << 20;
const MAX_ITEMS: usize = 10_000;
const MAX_RECENT_COMMITS: usize = 128;
const RETENTION_DAYS: u64 = 30;
const LIFETIME_SECS: u64 = RETENTION_DAYS * 86_400;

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
}

/// Inspects all native task-memory archives in `dir` without exposing sealed/encrypted fields.
pub fn inspect_all(dir: &Path) -> TaskMemorySummary {
    let mut summary = TaskMemorySummary::default();
    let Ok(entries) = fs::read_dir(dir) else {
        return summary;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(key) = name.strip_suffix(".json") else {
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
        summary.archive_count += 1;
        summary.total_bytes = summary.total_bytes.saturating_add(meta.len());
        if meta.len() as usize <= MAX_STORE_BYTES {
            if let Ok(bytes) = fs::read(&path) {
                if let Ok(arch) = serde_json::from_slice::<Archive>(&bytes) {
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
    summary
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
                        .filter_map(|it| it.get("type").and_then(|t| t.as_str()))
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
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(key) = name.strip_suffix(".json") else {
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
        let lock_path = dir.join(format!("{}.lock", key));
        if let Ok(_lock) = open_exclusive_lock(&lock_path) {
            if fs::remove_file(&path).is_ok() {
                removed += 1;
            }
            let _ = fs::remove_file(backup_path_for(&path));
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

#[derive(Serialize, Deserialize, Clone)]
struct Archive {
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

/// Stateful per-session Client-Side Memory handler backed by `%APPDATA%\OpenDive\task_memory\<key>.json`.
pub struct TaskMemorySession {
    _lock: ArchiveLock,
    path: PathBuf,
    archive: Archive,
    parts: Option<PendingChunks>,
    pending_request: Option<Value>,
    draft: Option<String>,
    /// Snapshot of the archive as offered at connect time so pagination stays stable across live writes.
    origin: Arc<Archive>,
    pinned_history: Option<Arc<Archive>>,
    page_time: u64,
    /// Tracks whether fast page-cache atomic writes have happened since the last durable fsync.
    needs_durable_sync: bool,
    last_durable_sync: std::time::Instant,
}

impl Drop for TaskMemorySession {
    fn drop(&mut self) {
        if self.needs_durable_sync {
            let _ = save_archive_atomic(&self.path, &self.archive, true);
            let _ = save_archive_atomic(&backup_path_for(&self.path), &self.archive, true);
            self.needs_durable_sync = false;
        }
    }
}

struct ArchiveRollback {
    revision: u64,
    next_task_id: u64,
    last_item_sequence: Option<u64>,
    tasks: Vec<(u64, Option<Value>)>,
    files: Vec<(String, Option<Value>)>,
    items: Vec<(String, Option<Value>)>,
    evicted_commit: Option<Commit>,
    pushed_commit: bool,
}

impl ArchiveRollback {
    fn capture(archive: &Archive) -> Self {
        Self {
            revision: archive.revision,
            next_task_id: archive.next_task_id,
            last_item_sequence: archive.last_item_sequence,
            tasks: Vec::new(),
            files: Vec::new(),
            items: Vec::new(),
            evicted_commit: None,
            pushed_commit: false,
        }
    }

    fn restore(self, archive: &mut Archive) {
        if self.pushed_commit {
            archive.recent.pop_back();
        }
        if let Some(evicted) = self.evicted_commit {
            archive.recent.push_front(evicted);
        }
        for (k, prev) in self.items.into_iter().rev() {
            match prev {
                Some(v) => {
                    archive.items.insert(k, v);
                }
                None => {
                    archive.items.remove(&k);
                }
            }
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
    }
}

impl Archive {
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
            items: BTreeMap::new(),
            recent: VecDeque::new(),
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

    fn mutate_in_place(
        &mut self,
        u: &Value,
    ) -> Result<(Vec<TaskMirrorDelta>, bool, ArchiveRollback), String> {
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

        let mut rb = ArchiveRollback::capture(self);
        let res = (|| -> Result<(Vec<TaskMirrorDelta>, bool), String> {
            let mut deltas = Vec::new();
            let mut snapshot_changed = false;
            for id in opt_list(u, "delete_task_ids")? {
                let tid = id
                    .as_u64()
                    .ok_or_else(|| "Invalid delete_task_ids entry".to_string())?;
                let prev = self.tasks.remove(&tid);
                rb.tasks.push((tid, prev));
                snapshot_changed = true;
                deltas.push(TaskMirrorDelta {
                    id: tid,
                    title: None,
                    state: None,
                    deleted: true,
                });
            }
            for t in opt_list(u, "upsert_tasks")? {
                let tid = req_u64(t, "id")?;
                let next_id = tid
                    .checked_add(1)
                    .ok_or_else(|| "Task ID overflow".to_string())?;
                self.next_task_id = self.next_task_id.max(next_id);
                let prev = self.tasks.insert(tid, t.clone());
                rb.tasks.push((tid, prev));
                snapshot_changed = true;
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
                deltas.push(TaskMirrorDelta {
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
            }
            if let Some(raw) = u.get("next_task_id") {
                if !raw.is_null() {
                    let nid = raw
                        .as_u64()
                        .ok_or_else(|| "Invalid next_task_id".to_string())?;
                    self.next_task_id = self.next_task_id.max(nid);
                }
            }
            for id in opt_list(u, "delete_file_ids")? {
                let fid = id
                    .as_str()
                    .ok_or_else(|| "Invalid delete_file_ids entry".to_string())?;
                let prev = self.files.remove(fid);
                rb.files.push((fid.to_owned(), prev));
                snapshot_changed = true;
            }
            for entry in opt_list(u, "upsert_files")? {
                let fid = req_str(entry, "id")?;
                let prev = self.files.insert(fid.to_owned(), entry.clone());
                rb.files.push((fid.to_owned(), prev));
                snapshot_changed = true;
            }
            for id in opt_list(u, "delete_item_ids")? {
                let iid = id
                    .as_str()
                    .ok_or_else(|| "Invalid delete_item_ids entry".to_string())?;
                let prev = self.items.remove(iid);
                rb.items.push((iid.to_owned(), prev));
            }
            let upsert_items = opt_list(u, "upsert_items")?;
            if upsert_items.len() > MAX_ITEMS {
                return Err("Task history full (exceeds 10,000 items)".to_string());
            }
            for entry in upsert_items {
                let iid = req_str(entry, "id")?;
                let prev = self.items.insert(iid.to_owned(), entry.clone());
                rb.items.push((iid.to_owned(), prev));
                if self.items.len() > MAX_ITEMS {
                    return Err("Task history full (exceeds 10,000 items)".to_string());
                }
            }
            if let Some(raw) = u.get("last_item_sequence") {
                if !raw.is_null() {
                    let seq = raw
                        .as_u64()
                        .ok_or_else(|| "Invalid last_item_sequence".to_string())?;
                    self.last_item_sequence = Some(seq);
                }
            }
            self.revision = self
                .revision
                .checked_add(1)
                .ok_or_else(|| "Revision overflow".to_string())?;
            Ok((deltas, snapshot_changed))
        })();

        match res {
            Ok((deltas, snapshot_changed)) => Ok((deltas, snapshot_changed, rb)),
            Err(e) => {
                rb.restore(self);
                Err(e)
            }
        }
    }
}

impl TaskMemorySession {
    /// Opens (and locks) the account's task-memory archive in `dir`.
    /// Never writes a speculative archive before the first committed `memory.update`.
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
        let path = dir.join(format!("{}.json", key));
        if let Ok(m) = fs::symlink_metadata(&path) {
            if m.file_type().is_symlink() {
                return Err("Refusing to follow symlinked task_memory archive".to_string());
            }
        }

        let mut archive = read_archive(&path)?;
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

        Ok(Self {
            _lock: ArchiveLock { _file: lock_file },
            path,
            origin: Arc::new(archive.clone()),
            archive,
            parts: None,
            pending_request: None,
            draft: None,
            pinned_history: None,
            page_time: now_unix_secs(),
            needs_durable_sync: false,
            last_durable_sync: std::time::Instant::now(),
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
        self.archive.items.len()
    }

    /// Consumes a deferred reconnect prompt (sent via `input.text.append` after the first history page).
    pub fn take_draft(&mut self) -> Option<String> {
        self.draft.take()
    }

    /// Attaches `history` and `state_snapshot` to the offer's `session` object, adds
    /// `submission_id` to initial user messages, and defers reconnect prompts when `revision > 0`.
    pub fn extend_offer(&mut self, session: &mut Value) -> Result<(), String> {
        let resume = self.is_resuming();
        let remaining = MAX_ITEMS.saturating_sub(self.archive.items.len());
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
                if self.archive.revision == 0 && self.archive.items.is_empty() {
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
            let (deltas, snapshot_changed, mut rb) = self.archive.mutate_in_place(u)?;
            if self.archive.recent.len() >= MAX_RECENT_COMMITS {
                rb.evicted_commit = self.archive.recent.pop_front();
            }
            self.archive.recent.push_back(Commit {
                id: id.to_owned(),
                revision: self.archive.revision,
                digest: digest_bytes,
            });
            rb.pushed_commit = true;
            if snapshot_changed {
                if let Err(e) = self.archive.snapshot() {
                    rb.restore(&mut self.archive);
                    return Err(e);
                }
            }
            // High-frequency item-only reasoning updates (~3/s) use atomic page-cache replacement
            // to avoid stalling the DataChannel event loop with repeated physical disk fsyncs;
            // task/file updates, periodic 10s checkpoints, and session Drop perform a durable fsync
            // and refresh the `<key>.json.bak` crash-recovery snapshot so NTFS power loss/reset
            // can never leave an unrecoverable zero-filled archive.
            let periodic_checkpoint =
                self.last_durable_sync.elapsed() >= std::time::Duration::from_secs(10);
            let durable = snapshot_changed || self.archive.revision == 1 || periodic_checkpoint;
            if let Err(e) = save_archive_atomic(&self.path, &self.archive, durable) {
                rb.restore(&mut self.archive);
                return Err(e);
            }
            if durable {
                let _ = save_archive_atomic(&backup_path_for(&self.path), &self.archive, true);
                self.last_durable_sync = std::time::Instant::now();
            }
            self.needs_durable_sync = !durable;
            (self.archive.revision, deltas)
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
        if self.pinned_history.is_none() || page == 0 {
            let selected = if self.origin.revision == rev && rev > 0 {
                self.origin.clone()
            } else if rev == self.archive.revision || (rev == 0 && self.origin.revision == 0) {
                Arc::new(self.archive.clone())
            } else {
                return Err(format!("Unknown history origin_revision={}", rev));
            };
            self.pinned_history = Some(selected);
            self.page_time = now_unix_secs();
        }
        let history = self.pinned_history.as_ref().unwrap();
        if history.revision != rev && !(rev == 0 && self.origin.revision == 0) {
            return Err(format!(
                "Stale history request rev={} (pinned={})",
                rev, history.revision
            ));
        }

        let mut items: Vec<&Value> = history
            .items
            .values()
            .filter(|item| !is_expired(item, self.page_time))
            .collect();
        items.sort_by(|a, b| {
            let ta = a["created"].as_f64().unwrap_or(0.0);
            let tb = b["created"].as_f64().unwrap_or(0.0);
            tb.total_cmp(&ta)
                .then_with(|| b["id"].as_str().cmp(&a["id"].as_str()))
        });
        let start = (page as usize * PAGE_ITEMS).min(items.len());
        let end = (start + PAGE_ITEMS).min(items.len());
        let json_bytes = serde_json::to_vec(&items[start..end])
            .map_err(|e| format!("Failed serializing history page: {}", e))?;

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
}

// --- Storage, Validation & Atomic Persistence ---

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

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

fn parse_validated_archive_bytes(bytes: &[u8]) -> Result<Archive, String> {
    let mut data: Archive = serde_json::from_slice(bytes)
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

fn read_archive_file_bytes(path: &Path) -> Result<Option<Vec<u8>>, String> {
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
    file.take(MAX_STORE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Failed reading archive: {}", e))?;
    if bytes.len() > MAX_STORE_BYTES {
        return Err("Task memory archive exceeds 32 MiB limit".to_string());
    }
    Ok(Some(bytes))
}

fn read_archive(path: &Path) -> Result<Archive, String> {
    let Some(bytes) = read_archive_file_bytes(path)? else {
        return Ok(Archive::fresh());
    };

    match parse_validated_archive_bytes(&bytes) {
        Ok(data) => {
            let now = now_unix_secs();
            if now.saturating_sub(data.created) >= LIFETIME_SECS {
                let _ = fs::remove_file(path);
                let _ = fs::remove_file(backup_path_for(path));
                return Ok(Archive::fresh());
            }
            Ok(data)
        }
        Err(primary_err) => {
            // 1. Try automatic crash-recovery from our last durable `.bak` checkpoint.
            let bak = backup_path_for(path);
            if let Ok(Some(bak_bytes)) = read_archive_file_bytes(&bak) {
                if let Ok(recovered) = parse_validated_archive_bytes(&bak_bytes) {
                    let _ = save_archive_atomic(path, &recovered, true);
                    return Ok(recovered);
                }
            }
            // 2. If the primary file is 100% NUL bytes (unmistakable NTFS crash/reset zero-fill
            //    artifact with zero user data present), remove it and start a clean archive so
            //    task memory self-heals instead of failing permanently on every reconnect.
            if !bytes.is_empty() && bytes.iter().all(|&b| b == 0) {
                let _ = fs::remove_file(path);
                return Ok(Archive::fresh());
            }
            Err(primary_err)
        }
    }
}

#[cfg(windows)]
fn atomic_replace_file(tmp: &Path, dst: &Path, durable: bool) -> Result<(), String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    extern "system" {
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;

    let to_wide = |p: &Path| -> Vec<u16> {
        OsStr::new(p)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    };
    let w_src = to_wide(tmp);
    let w_dst = to_wide(dst);
    let flags = if durable {
        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
    } else {
        MOVEFILE_REPLACE_EXISTING
    };
    let ok = unsafe { MoveFileExW(w_src.as_ptr(), w_dst.as_ptr(), flags) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        let _ = fs::remove_file(tmp);
        return Err(format!("Failed atomically replacing archive: {}", err));
    }
    Ok(())
}

#[cfg(not(windows))]
fn atomic_replace_file(tmp: &Path, dst: &Path, _durable: bool) -> Result<(), String> {
    fs::rename(tmp, dst).map_err(|e| {
        let _ = fs::remove_file(tmp);
        format!("Failed replacing archive: {}", e)
    })
}

fn save_archive_atomic(path: &Path, next: &Archive, durable: bool) -> Result<(), String> {
    let bytes = serde_json::to_vec(next)
        .map_err(|e| format!("Failed serializing archive: {}", e))?;
    if bytes.len() > MAX_STORE_BYTES {
        return Err("Local task memory exceeds 32 MiB limit".to_string());
    }
    let dir = path
        .parent()
        .ok_or_else(|| "Missing archive parent directory".to_string())?;
    let tmp_name = format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("archive"),
        Uuid::new_v4().simple()
    );
    let tmp_path = dir.join(tmp_name);
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("Failed creating temp archive: {}", e))?;
        f.write_all(&bytes)
            .map_err(|e| format!("Failed writing temp archive: {}", e))?;
        if durable {
            f.sync_all()
                .map_err(|e| format!("Failed syncing temp archive: {}", e))?;
        }
    }
    atomic_replace_file(&tmp_path, path, durable)
}

fn is_expired(item: &Value, at: u64) -> bool {
    item["expires_at"]
        .as_f64()
        .map(|end| end <= at as f64)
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
        assert_eq!(offer["state_snapshot"]["revision"], 0);
        assert!(offer["input"][0]["submission_id"].is_string());

        // Empty-archive initial history request is deferred until first update commits
        let deferred = sess.handle_event(&history_req(0, 0, "gzip-binary-v1")).unwrap();
        assert!(deferred.deferred_initial_page);
        assert!(deferred.outbound.is_empty());

        let committed = sess.handle_event(&first_update()).unwrap();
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

        // Reconnect while task 7 is still active/queued -> ALWAYS open fresh history stream
        // (`resume=false`, new `history.id`) while preserving full tasks/files/revision snapshot
        // so OpenAI's server never hangs waiting for an expired server-side stream!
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
        assert!(dir.join("acct_a.json").exists());
        assert!(!dir.join("acct_b.json").exists());

        drop(s1);
        let removed2 = reset_all(&dir).unwrap();
        assert_eq!(removed2, 1);
        assert!(!dir.join("acct_a.json").exists());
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
        assert!(!sess.archive.items.contains_key("3"));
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
        let disk_summary = inspect_all(&dir);
        assert_eq!(disk_summary.archive_count, 1);
        assert_eq!(disk_summary.total_tasks, 2);
        assert_eq!(disk_summary.pending_tasks, 1);
        assert_eq!(disk_summary.total_items, 2);
        assert_eq!(disk_summary.max_revision, 1);
        assert!(disk_summary.total_bytes > 0);
        drop(sess);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn recovers_from_backup_or_zero_filled_ntfs_corruption() {
        let dir = temp_dir();
        let mut sess = TaskMemorySession::open(&dir, "crash_rec").unwrap();
        sess.handle_event(&first_update()).unwrap();
        assert_eq!(sess.revision(), 1);
        drop(sess);

        // Simulate NTFS zero-fill on primary file while `.bak` survives -> restores revision=1!
        let primary = dir.join("crash_rec.json");
        let bak = backup_path_for(&primary);
        assert!(bak.exists());
        fs::write(&primary, vec![0u8; 4096]).unwrap();
        let recovered = TaskMemorySession::open(&dir, "crash_rec").unwrap();
        assert_eq!(recovered.revision(), 1);
        assert_eq!(recovered.task_count(), 1);
        drop(recovered);

        // Simulate NTFS zero-fill with NO `.bak` -> self-heals cleanly to fresh archive instead of failing!
        let _ = fs::remove_file(&bak);
        fs::write(&primary, vec![0u8; 8192]).unwrap();
        let fresh = TaskMemorySession::open(&dir, "crash_rec").unwrap();
        assert_eq!(fresh.revision(), 0);
        assert!(!primary.exists());
        drop(fresh);

        // Non-zero corrupt JSON with NO `.bak` STILL refuses to overwrite so inspectable data is preserved!
        fs::write(&primary, b"{not valid json").unwrap();
        let err = TaskMemorySession::open(&dir, "crash_rec").err().unwrap();
        assert!(err.contains("Corrupt task_memory archive"));
        let _ = fs::remove_dir_all(dir);
    }
}
