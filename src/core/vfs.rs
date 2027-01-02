//! Official Skydive-aligned local sandboxed VFS, `VFSPatch` applier, Task Workspace state,
//! Recent Sessions archive, and Feedback store.
//!
//! Mirrors `Skydive.exe` (`DesktopControl/VFS*`, `SQLite/note_files`, `TaskWorkspaceWindows`,
//! `FeedbackWindowWindows`):
//! - Sandboxed virtual paths: `memory.md`, `preferences.md`, `notes.md`, `task<N>/notes.md`, etc.
//! - Rejects path traversal (`..`), absolute/drive paths, control characters, and Windows
//!   reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM0..COM9`, `LPT0..LPT9`).
//! - Full `VFSPatch` transaction parser (`*** Begin Patch` .. `*** End Patch` with Add/Update/Delete).
//! - Persists cleanly under `%APPDATA%\OpenDive\vfs\` and `%APPDATA%\OpenDive\workspace.json`.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const DEFAULT_PREFERENCES_CONTENT: &str = "# OpenDive Preferences\n\n- Language: zh-CN / en-US\n- High-risk operations require explicit confirmation.\n";
const DEFAULT_MEMORY_CONTENT: &str = "# OpenDive Memory\n\nLong-term notes and user preferences remembered across Skydive tasks.\n";
const RESET_MEMORY_CONTENT: &str = "# OpenDive Memory\n\nMemory reset by user.\n";
pub const HANDOFF_MEMORY_PATH: &str = "handoff_memory.md";

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VfsFileMeta {
    pub path: String,
    pub task_id: u32,
    pub size_bytes: usize,
    pub touched_unix: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VfsFileEntry {
    pub path: String,
    pub task_id: u32,
    pub contents: String,
    pub touched_unix: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TaskRecord {
    pub id: String,
    pub title: String,
    pub state: String, // "active" | "paused" | "finished" | "dismissed"
    pub created_unix: u64,
    pub updated_unix: u64,
    pub notes_path: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecentSessionRecord {
    pub session_id: String,
    pub prompt: String,
    pub model: String,
    pub account: String,
    pub started_unix: u64,
    pub ended_unix: Option<u64>,
    pub status: String,
    pub commands_executed: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FeedbackEntry {
    pub id: String,
    pub session_id: String,
    pub rating: String, // "good" | "bad" | "neutral"
    pub note: String,
    pub created_unix: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedWorkspace {
    #[serde(default)]
    files: BTreeMap<String, VfsFileEntry>,
    #[serde(default)]
    tasks: Vec<TaskRecord>,
    #[serde(default)]
    active_task_id: Option<String>,
    #[serde(default)]
    working_title: Option<String>,
    #[serde(default)]
    recent_sessions: Vec<RecentSessionRecord>,
    #[serde(default)]
    feedback: Vec<FeedbackEntry>,
}

pub struct VfsStore {
    data_dir: PathBuf,
    ws: PersistedWorkspace,
}

impl VfsStore {
    pub fn load_from_dir(data_dir: PathBuf) -> Self {
        let ws_path = data_dir.join("workspace.json");
        let mut ws: PersistedWorkspace = fs::read_to_string(&ws_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();

        // Ensure default Skydive files exist in the VFS index (preferences.md & memory.md)
        let now = now_unix_secs();
        ws.files
            .entry("preferences.md".to_string())
            .or_insert_with(|| VfsFileEntry {
                path: "preferences.md".to_string(),
                task_id: 0,
                contents: DEFAULT_PREFERENCES_CONTENT.to_string(),
                touched_unix: now,
            });
        ws.files
            .entry("memory.md".to_string())
            .or_insert_with(|| VfsFileEntry {
                path: "memory.md".to_string(),
                task_id: 0,
                contents: DEFAULT_MEMORY_CONTENT.to_string(),
                touched_unix: now,
            });

        let store = Self { data_dir, ws };
        let _ = store.sync_disk();
        store
    }

    fn sync_disk(&self) -> Result<(), String> {
        fs::create_dir_all(&self.data_dir)
            .map_err(|e| format!("Failed creating data dir: {}", e))?;
        let vfs_root = self.data_dir.join("vfs");
        fs::create_dir_all(&vfs_root).map_err(|e| format!("Failed creating vfs dir: {}", e))?;
        for entry in self.ws.files.values() {
            let full = vfs_root.join(entry.path.replace('/', std::path::MAIN_SEPARATOR_STR));
            if let Some(parent) = full.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(&full, &entry.contents);
        }
        let body = serde_json::to_string_pretty(&self.ws)
            .map_err(|e| format!("Failed serializing workspace: {}", e))?;
        fs::write(self.data_dir.join("workspace.json"), body)
            .map_err(|e| format!("Failed writing workspace.json: {}", e))
    }

    pub fn validate_path(raw: &str) -> Result<(String, u32), String> {
        let trimmed = raw.trim().replace('\\', "/");
        let norm = trimmed.trim_start_matches("./").trim_start_matches('/');
        if norm.is_empty() || norm.len() > 200 {
            return Err("Use a VFS path such as notes.md or task1/notes.md.".to_string());
        }
        if norm.contains(':') || norm.chars().any(|c| c.is_control()) {
            return Err("Invalid VFS path characters.".to_string());
        }
        let mut clean_parts = Vec::new();
        for seg in norm.split('/') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err("Use a VFS path such as notes.md or task1/notes.md.".to_string());
            }
            let stem = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
            if is_windows_reserved_name(&stem) {
                return Err(format!("Reserved Windows filename not allowed: {}", seg));
            }
            clean_parts.push(seg);
        }
        let joined = clean_parts.join("/");
        let task_id = parse_task_dir_id(&clean_parts);
        Ok((joined, task_id))
    }

    pub fn list_files(&self, prefix: Option<&str>) -> Vec<VfsFileMeta> {
        let pfx = prefix
            .map(|s| s.trim().replace('\\', "/"))
            .filter(|s| !s.is_empty());
        self.ws
            .files
            .values()
            .filter(|f| match &pfx {
                Some(p) => f.path == *p || f.path.starts_with(&format!("{}/", p.trim_end_matches('/'))),
                None => true,
            })
            .map(|f| VfsFileMeta {
                path: f.path.clone(),
                task_id: f.task_id,
                size_bytes: f.contents.len(),
                touched_unix: f.touched_unix,
            })
            .collect()
    }

    pub fn list_directories(&self) -> Vec<String> {
        let mut dirs = std::collections::BTreeSet::new();
        dirs.insert("(root)".to_string());
        for path in self.ws.files.keys() {
            if let Some((dir, _)) = path.split_once('/') {
                dirs.insert(dir.to_string());
            }
        }
        dirs.into_iter().collect()
    }

    pub fn read_file(&self, path: &str) -> Result<VfsFileEntry, String> {
        let (norm, _) = Self::validate_path(path)?;
        self.ws
            .files
            .get(&norm)
            .cloned()
            .ok_or_else(|| format!("File not found: {}", norm))
    }

    pub fn write_file(&mut self, path: &str, contents: String) -> Result<VfsFileEntry, String> {
        let (norm, task_id) = Self::validate_path(path)?;
        if contents.len() > 2 * 1024 * 1024 {
            return Err("File content exceeds 2 MiB VFS limit.".to_string());
        }
        let entry = VfsFileEntry {
            path: norm.clone(),
            task_id,
            contents,
            touched_unix: now_unix_secs(),
        };
        self.ws.files.insert(norm, entry.clone());
        let _ = self.sync_disk();
        Ok(entry)
    }

    pub fn append_file(&mut self, path: &str, text: &str) -> Result<VfsFileEntry, String> {
        let (norm, task_id) = Self::validate_path(path)?;
        let now = now_unix_secs();
        let entry = self
            .ws
            .files
            .entry(norm.clone())
            .or_insert_with(|| VfsFileEntry {
                path: norm.clone(),
                task_id,
                contents: String::new(),
                touched_unix: now,
            });
        if !entry.contents.is_empty() && !entry.contents.ends_with('\n') && !text.starts_with('\n')
        {
            entry.contents.push('\n');
        }
        entry.contents.push_str(text);
        entry.touched_unix = now;
        let out = entry.clone();
        let _ = self.sync_disk();
        Ok(out)
    }

    pub fn delete_file(&mut self, path: &str) -> Result<(), String> {
        let (norm, _) = Self::validate_path(path)?;
        if self.ws.files.remove(&norm).is_none() {
            return Err(format!("File not found: {}", norm));
        }
        let full = self
            .data_dir
            .join("vfs")
            .join(norm.replace('/', std::path::MAIN_SEPARATOR_STR));
        let _ = fs::remove_file(full);
        let _ = self.sync_disk();
        Ok(())
    }

    pub fn search_files(&self, query: &str) -> Vec<Value> {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return Vec::new();
        }
        let mut hits = Vec::new();
        for entry in self.ws.files.values() {
            for (idx, line) in entry.contents.lines().enumerate() {
                if line.to_ascii_lowercase().contains(&q) {
                    hits.push(json!({
                        "path": entry.path,
                        "line": idx + 1,
                        "text": line.chars().take(180).collect::<String>(),
                    }));
                    if hits.len() >= 100 {
                        return hits;
                    }
                }
            }
        }
        hits
    }

    /// Applies an official Skydive `VFSPatch` (`*** Begin Patch ... *** End Patch`) atomically.
    pub fn apply_patch(&mut self, patch_text: &str) -> Result<Vec<String>, String> {
        let lines: Vec<&str> = patch_text.lines().collect();
        let start = lines
            .iter()
            .position(|l| l.trim() == "*** Begin Patch")
            .ok_or_else(|| "Enclose the patch in *** Begin Patch and *** End Patch.".to_string())?;
        let end = lines
            .iter()
            .rposition(|l| l.trim() == "*** End Patch")
            .filter(|&e| e > start)
            .ok_or_else(|| "Enclose the patch in *** Begin Patch and *** End Patch.".to_string())?;

        let body = &lines[start + 1..end];
        if body.is_empty() {
            return Err("The patch has no file edits.".to_string());
        }

        // Work on a cloned map so failures roll back atomically!
        let mut staged = self.ws.files.clone();
        let mut touched = Vec::new();
        let now = now_unix_secs();
        let mut i = 0usize;

        while i < body.len() {
            let line = body[i];
            if let Some(rest) = line.strip_prefix("*** Add File:") {
                let (norm, task_id) = Self::validate_path(rest)?;
                i += 1;
                let mut content_lines = Vec::new();
                while i < body.len() && !body[i].starts_with("*** ") {
                    let l = body[i];
                    if let Some(added) = l.strip_prefix('+') {
                        content_lines.push(added);
                    } else {
                        content_lines.push(l);
                    }
                    i += 1;
                }
                staged.insert(
                    norm.clone(),
                    VfsFileEntry {
                        path: norm.clone(),
                        task_id,
                        contents: content_lines.join("\n"),
                        touched_unix: now,
                    },
                );
                touched.push(format!("added:{}", norm));
            } else if let Some(rest) = line.strip_prefix("*** Delete File:") {
                let (norm, _) = Self::validate_path(rest)?;
                if staged.remove(&norm).is_none() {
                    return Err(format!("File not found: {}", norm));
                }
                touched.push(format!("deleted:{}", norm));
                i += 1;
            } else if let Some(rest) = line.strip_prefix("*** Update File:") {
                let (norm, _) = Self::validate_path(rest)?;
                let orig = staged
                    .get(&norm)
                    .ok_or_else(|| format!("File not found: {}", norm))?
                    .contents
                    .clone();
                i += 1;
                let hunk_start = i;
                while i < body.len() && !body[i].starts_with("*** ") {
                    i += 1;
                }
                let hunk_lines = &body[hunk_start..i];
                if hunk_lines.is_empty() {
                    return Err(format!("Empty update for {}", norm));
                }
                let updated = apply_unified_hunks(&orig, hunk_lines)?;
                if let Some(entry) = staged.get_mut(&norm) {
                    entry.contents = updated;
                    entry.touched_unix = now;
                }
                touched.push(format!("updated:{}", norm));
            } else if line.trim().is_empty() {
                i += 1;
            } else {
                return Err(format!(
                    "Expected an Add File, Update File, or Delete File header. Got {}",
                    line
                ));
            }
        }

        if touched.is_empty() {
            return Err("The patch has no file edits.".to_string());
        }
        self.ws.files = staged;
        let _ = self.sync_disk();
        Ok(touched)
    }

    pub fn reset_memory(&mut self) -> Result<(), String> {
        let now = now_unix_secs();
        self.ws.files.retain(|k, _| k == "preferences.md");
        self.ws.files.insert(
            "memory.md".to_string(),
            VfsFileEntry {
                path: "memory.md".to_string(),
                task_id: 0,
                contents: RESET_MEMORY_CONTENT.to_string(),
                touched_unix: now,
            },
        );
        self.ws.tasks.clear();
        self.ws.active_task_id = None;
        self.ws.working_title = None;
        let _ = crate::core::task_memory::reset_all(&self.data_dir.join("task_memory"));
        let _ = self.sync_disk();
        Ok(())
    }

    // --- Task Lifecycle (`task.activate`, `task.dismiss`, `task.finish`, `computer.label.updated`) ---

    pub fn activate_task(&mut self, task_id: Option<&str>, title: Option<&str>) -> TaskRecord {
        let now = now_unix_secs();
        let id = task_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| format!("task{}", self.ws.tasks.len() + 1));
        let clean_title = title
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| format!("Task {}", id));
        let notes_path = format!("{}/notes.md", id);

        if let Some(existing) = self.ws.tasks.iter_mut().find(|t| t.id == id) {
            existing.state = "active".to_string();
            if title.is_some() {
                existing.title = clean_title.clone();
            }
            existing.updated_unix = now;
            let rec = existing.clone();
            self.ws.active_task_id = Some(id);
            self.ws.working_title = Some(rec.title.clone());
            let _ = self.sync_disk();
            return rec;
        }

        let rec = TaskRecord {
            id: id.clone(),
            title: clean_title.clone(),
            state: "active".to_string(),
            created_unix: now,
            updated_unix: now,
            notes_path: Some(notes_path.clone()),
        };
        self.ws.tasks.insert(0, rec.clone());
        if self.ws.tasks.len() > 64 {
            self.ws.tasks.truncate(64);
        }
        self.ws.active_task_id = Some(id);
        self.ws.working_title = Some(clean_title);
        if !self.ws.files.contains_key(&notes_path) {
            let _ = self.write_file(&notes_path, format!("# {}\n\n", rec.title));
        }
        let _ = self.sync_disk();
        rec
    }

    pub fn dismiss_task(&mut self, task_id: Option<&str>) -> Option<TaskRecord> {
        let now = now_unix_secs();
        let target = task_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or_else(|| self.ws.active_task_id.clone())?;
        let mut out = None;
        if let Some(t) = self.ws.tasks.iter_mut().find(|t| t.id == target) {
            t.state = "dismissed".to_string();
            t.updated_unix = now;
            out = Some(t.clone());
        }
        if self.ws.active_task_id.as_deref() == Some(target.as_str()) {
            self.ws.active_task_id = None;
            self.ws.working_title = None;
        }
        let _ = self.sync_disk();
        out
    }

    pub fn finish_active_task(&mut self, task_id: Option<&str>) {
        let now = now_unix_secs();
        let target = task_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or_else(|| self.ws.active_task_id.clone());
        if let Some(tid) = target {
            if let Some(t) = self.ws.tasks.iter_mut().find(|t| t.id == tid) {
                t.state = "finished".to_string();
                t.updated_unix = now;
            }
            if self.ws.active_task_id.as_deref() == Some(tid.as_str()) {
                self.ws.active_task_id = None;
            }
            let _ = self.sync_disk();
        }
    }

    pub fn set_working_title(&mut self, title: Option<String>) {
        self.ws.working_title = title.and_then(|s| {
            let t = s.trim().to_string();
            if t.is_empty() {
                None
            } else {
                Some(t)
            }
        });
        if let (Some(ref tid), Some(ref title_val)) = (&self.ws.active_task_id, &self.ws.working_title) {
            if let Some(t) = self.ws.tasks.iter_mut().find(|t| t.id == *tid) {
                t.title = title_val.clone();
                t.updated_unix = now_unix_secs();
            }
        }
        let _ = self.sync_disk();
    }

    pub fn working_title(&self) -> Option<String> {
        self.ws.working_title.clone()
    }

    pub fn list_tasks(&self) -> Vec<TaskRecord> {
        self.ws.tasks.clone()
    }

    pub fn handoff_disk_path(&self) -> PathBuf {
        self.data_dir.join("vfs").join(HANDOFF_MEMORY_PATH)
    }

    /// Reloads `%APPDATA%\OpenDive\vfs\handoff_memory.md` into `VfsStore` if an external editor
    /// or a live Skydive extraction session updated the file on disk.
    pub fn sync_handoff_from_disk_if_newer(&mut self) -> bool {
        let disk_path = self.handoff_disk_path();
        let Ok(meta) = fs::symlink_metadata(&disk_path) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
            return false;
        }
        let disk_mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let existing_mtime = self
            .ws
            .files
            .get(HANDOFF_MEMORY_PATH)
            .map(|f| f.touched_unix)
            .unwrap_or(0);
        let needs_reload = !self.ws.files.contains_key(HANDOFF_MEMORY_PATH)
            || disk_mtime > existing_mtime;
        if !needs_reload {
            return false;
        }
        let Ok(contents) = fs::read_to_string(&disk_path) else {
            return false;
        };
        let normalized = contents.trim_start_matches('\u{feff}').to_string();
        if let Some(prev) = self.ws.files.get(HANDOFF_MEMORY_PATH) {
            if prev.contents == normalized {
                return false;
            }
        }
        self.ws.files.insert(
            HANDOFF_MEMORY_PATH.to_string(),
            VfsFileEntry {
                path: HANDOFF_MEMORY_PATH.to_string(),
                task_id: 0,
                contents: normalized,
                touched_unix: disk_mtime.max(now_unix_secs()),
            },
        );
        let _ = self.sync_disk();
        true
    }

    /// Appends a pinned historical task entry from another account into `handoff_memory.md`.
    pub fn append_pinned_handoff_task(
        &mut self,
        id: u64,
        state: &str,
        date_str: &str,
        title: &str,
        request: &str,
    ) -> Result<VfsFileEntry, String> {
        self.sync_handoff_from_disk_if_newer();
        let clean_title: String = title
            .replace(['\r', '\n'], " ")
            .trim()
            .chars()
            .take(180)
            .collect();
        let clean_req: String = request
            .replace(['\r', '\n'], " ")
            .trim()
            .chars()
            .take(260)
            .collect();
        let mut line = format!("- #{} [{} · {}] {}", id, state, date_str, clean_title);
        if !clean_req.is_empty() && clean_req != clean_title {
            line.push_str(&format!(" — {}", clean_req));
        }
        if !self.ws.files.contains_key(HANDOFF_MEMORY_PATH) {
            let initial = format!(
                "# Cross-Account Memory Handoff\n\n## Pinned Previous Tasks\n{}\n",
                line
            );
            return self.write_file(HANDOFF_MEMORY_PATH, initial);
        }
        if let Some(cur) = self.ws.files.get(HANDOFF_MEMORY_PATH) {
            if cur.contents.contains(&format!("- #{} ", id)) {
                return Ok(cur.clone());
            }
        }
        self.append_file(HANDOFF_MEMORY_PATH, &line)
    }

    /// Imports Markdown text (from exported docs like `user_memory.md` / `Skydive-preferences.md`)
    /// into `handoff_memory.md` (either replacing or appending with a section header).
    pub fn import_handoff_markdown(
        &mut self,
        source_name: Option<&str>,
        markdown: &str,
        replace: bool,
    ) -> Result<VfsFileEntry, String> {
        self.sync_handoff_from_disk_if_newer();
        let clean = markdown.trim_start_matches('\u{feff}').trim();
        if clean.is_empty() {
            return Err("Markdown content is empty.".to_string());
        }
        if clean.len() > 2 * 1024 * 1024 {
            return Err("Markdown exceeds 2 MiB VFS limit.".to_string());
        }
        let header = source_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|n| format!("## Imported from {}\n\n", n))
            .unwrap_or_default();
        if replace || !self.ws.files.contains_key(HANDOFF_MEMORY_PATH) {
            let body = if header.is_empty() {
                format!("{}\n", clean)
            } else {
                format!("# Cross-Account Memory Handoff\n\n{}{}\n", header, clean)
            };
            self.write_file(HANDOFF_MEMORY_PATH, body)
        } else {
            let block = format!("\n{}{}\n", header, clean);
            self.append_file(HANDOFF_MEMORY_PATH, &block)
        }
    }

    /// Builds optional standing instructions from customized user VFS files (`preferences.md`,
    /// `memory.md`, `handoff_memory.md`, and root-level notes) for Skydive's native `session.context` field.
    /// Untouched default templates are skipped so fresh installs send no noise.
    pub fn build_standing_context(&self, max_chars: usize) -> Option<String> {
        if max_chars == 0 {
            return None;
        }
        let mut sections: Vec<String> = Vec::new();
        let mut push_if_custom = |path: &str, entry: &VfsFileEntry| {
            let trimmed = entry.contents.trim();
            if trimmed.is_empty() {
                return;
            }
            if path == "preferences.md" && trimmed == DEFAULT_PREFERENCES_CONTENT.trim() {
                return;
            }
            if path == "memory.md"
                && (trimmed == DEFAULT_MEMORY_CONTENT.trim()
                    || trimmed == RESET_MEMORY_CONTENT.trim())
            {
                return;
            }
            sections.push(format!("[{}]\n{}", path, trimmed));
        };

        if let Some(p) = self.ws.files.get("preferences.md") {
            push_if_custom("preferences.md", p);
        }
        if let Some(m) = self.ws.files.get("memory.md") {
            push_if_custom("memory.md", m);
        }
        if let Some(h) = self.ws.files.get(HANDOFF_MEMORY_PATH) {
            push_if_custom(HANDOFF_MEMORY_PATH, h);
        }
        for (path, entry) in &self.ws.files {
            if path == "preferences.md"
                || path == "memory.md"
                || path == HANDOFF_MEMORY_PATH
                || path.contains('/')
            {
                continue;
            }
            push_if_custom(path, entry);
        }

        if sections.is_empty() {
            return None;
        }
        let joined = sections.join("\n\n");
        let bounded: String = joined.chars().take(max_chars).collect();
        let trimmed = bounded.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    /// Mirrors an official Skydive Client-Side Memory task upsert into the local Web Panel
    /// task list without synthesizing spurious note files.
    pub fn sync_native_task(&mut self, task_id: u64, title: Option<&str>, state: Option<&str>) {
        let now = now_unix_secs();
        let id = format!("task{}", task_id);
        let mapped_state = match state {
            Some("done") => "finished",
            Some(s) if !s.trim().is_empty() => s.trim(),
            _ => "active",
        };
        let clean_title = title
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(180).collect::<String>());

        if let Some(existing) = self.ws.tasks.iter_mut().find(|t| t.id == id) {
            if let Some(ref t) = clean_title {
                existing.title = t.clone();
            }
            existing.state = mapped_state.to_string();
            existing.updated_unix = now;
        } else {
            let rec = TaskRecord {
                id: id.clone(),
                title: clean_title
                    .clone()
                    .unwrap_or_else(|| format!("Task {}", task_id)),
                state: mapped_state.to_string(),
                created_unix: now,
                updated_unix: now,
                notes_path: None,
            };
            self.ws.tasks.insert(0, rec);
            if self.ws.tasks.len() > 64 {
                self.ws.tasks.truncate(64);
            }
        }

        if mapped_state == "active" {
            self.ws.active_task_id = Some(id);
            if let Some(t) = clean_title {
                self.ws.working_title = Some(t);
            }
        } else if self.ws.active_task_id.as_deref() == Some(id.as_str()) {
            self.ws.active_task_id = None;
        }
        let _ = self.sync_disk();
    }

    /// Removes a mirrored native task when `delete_task_ids` arrives from `memory.update`.
    pub fn delete_native_task(&mut self, task_id: u64) {
        let id = format!("task{}", task_id);
        let before = self.ws.tasks.len();
        self.ws.tasks.retain(|t| t.id != id);
        if self.ws.active_task_id.as_deref() == Some(id.as_str()) {
            self.ws.active_task_id = None;
            self.ws.working_title = None;
        }
        if self.ws.tasks.len() != before {
            let _ = self.sync_disk();
        }
    }

    // --- Recent Sessions & Feedback (`FeedbackWindowWindows`) ---

    pub fn record_session_start(&mut self, session_id: &str, prompt: &str, model: &str, account: &str) {
        let now = now_unix_secs();
        self.ws.recent_sessions.retain(|s| s.session_id != session_id);
        self.ws.recent_sessions.insert(
            0,
            RecentSessionRecord {
                session_id: session_id.to_string(),
                prompt: prompt.chars().take(160).collect(),
                model: model.to_string(),
                account: account.to_string(),
                started_unix: now,
                ended_unix: None,
                status: "live".to_string(),
                commands_executed: 0,
            },
        );
        if self.ws.recent_sessions.len() > 40 {
            self.ws.recent_sessions.truncate(40);
        }
        let _ = self.sync_disk();
    }

    pub fn record_session_end(&mut self, session_id: &str, status: &str, commands_executed: usize) {
        let now = now_unix_secs();
        if let Some(rec) = self
            .ws
            .recent_sessions
            .iter_mut()
            .find(|s| s.session_id == session_id)
        {
            rec.ended_unix = Some(now);
            rec.status = status.to_string();
            rec.commands_executed = commands_executed;
            let _ = self.sync_disk();
        }
    }

    pub fn recent_sessions(&self) -> Vec<RecentSessionRecord> {
        self.ws.recent_sessions.clone()
    }

    pub fn submit_feedback(
        &mut self,
        session_id: String,
        rating: String,
        note: String,
    ) -> Result<FeedbackEntry, String> {
        let trimmed = note.trim();
        if trimmed.is_empty() {
            return Err("Feedback note is required.".to_string());
        }
        if trimmed.chars().count() > 4000 {
            return Err("Shorten the feedback note before sending.".to_string());
        }
        let clean_rating = match rating.as_str() {
            "good" | "bad" => rating,
            _ => "neutral".to_string(),
        };
        let entry = FeedbackEntry {
            id: format!("fb_{}", &Uuid::new_v4().simple().to_string()[..10]),
            session_id: if session_id.trim().is_empty() {
                self.ws
                    .recent_sessions
                    .first()
                    .map(|s| s.session_id.clone())
                    .unwrap_or_else(|| "local".to_string())
            } else {
                session_id.trim().to_string()
            },
            rating: clean_rating,
            note: trimmed.to_string(),
            created_unix: now_unix_secs(),
        };
        self.ws.feedback.insert(0, entry.clone());
        if self.ws.feedback.len() > 100 {
            self.ws.feedback.truncate(100);
        }
        let _ = self.sync_disk();
        Ok(entry)
    }

    pub fn list_feedback(&self) -> Vec<FeedbackEntry> {
        self.ws.feedback.clone()
    }

    /// Executes an official Skydive local VFS / Notes tool invocation and produces JSON output
    /// suitable for `tool.result.submit` or `computer.command.results`.
    pub fn execute_tool_call(&mut self, tool_name: &str, args: &Value) -> Result<Value, String> {
        let name = tool_name
            .trim()
            .strip_prefix("vfs.")
            .or_else(|| tool_name.trim().strip_prefix("notes."))
            .unwrap_or(tool_name.trim());
        match name {
            "list" | "list_files" | "vfs_list" => {
                let prefix = args
                    .get("directory")
                    .or_else(|| args.get("prefix"))
                    .or_else(|| args.get("path"))
                    .and_then(|v| v.as_str());
                let files = self.list_files(prefix);
                Ok(json!({ "files": files, "directories": self.list_directories() }))
            }
            "read" | "read_file" | "vfs_read" => {
                let path = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Missing path".to_string())?;
                let f = self.read_file(path)?;
                Ok(json!({ "path": f.path, "contents": f.contents, "touched_unix": f.touched_unix }))
            }
            "write" | "write_file" | "vfs_write" => {
                let path = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Missing path".to_string())?;
                let contents = args
                    .get("contents")
                    .or_else(|| args.get("content"))
                    .or_else(|| args.get("text"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let f = self.write_file(path, contents.to_string())?;
                Ok(json!({ "path": f.path, "bytes": f.contents.len(), "saved": true }))
            }
            "append" | "append_file" | "vfs_append" => {
                let path = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Missing path".to_string())?;
                let text = args
                    .get("text")
                    .or_else(|| args.get("contents"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let f = self.append_file(path, text)?;
                Ok(json!({ "path": f.path, "bytes": f.contents.len(), "saved": true }))
            }
            "delete" | "delete_file" | "vfs_delete" => {
                let path = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Missing path".to_string())?;
                self.delete_file(path)?;
                Ok(json!({ "path": path, "deleted": true }))
            }
            "search" | "search_files" | "vfs_search" => {
                let query = args
                    .get("query")
                    .or_else(|| args.get("pattern"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let matches = self.search_files(query);
                Ok(json!({ "matches": matches }))
            }
            "patch" | "apply_patch" | "vfs_patch" => {
                let patch = args
                    .get("patch")
                    .or_else(|| args.get("input"))
                    .or_else(|| args.get("text"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Missing patch text".to_string())?;
                let touched = self.apply_patch(patch)?;
                Ok(json!({ "applied": true, "changes": touched }))
            }
            _ => Err(format!("Tool not declared by Skydive: {}", tool_name)),
        }
    }

    #[allow(dead_code)]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }
}

fn is_windows_reserved_name(upper_stem: &str) -> bool {
    if matches!(upper_stem, "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    if upper_stem.len() == 4
        && (upper_stem.starts_with("COM") || upper_stem.starts_with("LPT"))
        && upper_stem.as_bytes()[3].is_ascii_digit()
    {
        return true;
    }
    false
}

fn parse_task_dir_id(parts: &[&str]) -> u32 {
    if parts.len() >= 2 {
        if let Some(num) = parts[0].strip_prefix("task") {
            if let Ok(n) = num.parse::<u32>() {
                return n;
            }
        }
    }
    0
}

fn apply_unified_hunks(orig: &str, hunk_lines: &[&str]) -> Result<String, String> {
    let mut file_lines: Vec<String> = if orig.is_empty() {
        Vec::new()
    } else {
        orig.lines().map(String::from).collect()
    };

    // Split into hunks starting with `@@` (or treat whole block as one hunk if no `@@`)
    let mut hunks: Vec<Vec<&str>> = Vec::new();
    let mut cur: Vec<&str> = Vec::new();
    for &line in hunk_lines {
        if line.starts_with("@@") {
            if !cur.is_empty() {
                hunks.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(line);
        }
    }
    if !cur.is_empty() {
        hunks.push(cur);
    }

    for hunk in hunks {
        let mut old_seq: Vec<&str> = Vec::new();
        let mut new_seq: Vec<&str> = Vec::new();
        for &l in &hunk {
            if let Some(rem) = l.strip_prefix('-') {
                old_seq.push(rem);
            } else if let Some(add) = l.strip_prefix('+') {
                new_seq.push(add);
            } else if let Some(ctx) = l.strip_prefix(' ') {
                old_seq.push(ctx);
                new_seq.push(ctx);
            } else {
                old_seq.push(l);
                new_seq.push(l);
            }
        }
        if old_seq.is_empty() {
            for s in new_seq {
                file_lines.push(s.to_string());
            }
            continue;
        }
        let pos = (0..=file_lines.len().saturating_sub(old_seq.len()))
            .find(|&start| {
                old_seq
                    .iter()
                    .enumerate()
                    .all(|(k, &want)| file_lines[start + k] == want)
            })
            .ok_or_else(|| "Patch hunk context not found in target file.".to_string())?;
        let replacement: Vec<String> = new_seq.into_iter().map(String::from).collect();
        file_lines.splice(pos..pos + old_seq.len(), replacement);
    }

    Ok(file_lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vfs_path_validation_blocks_traversal_and_reserved() {
        assert!(VfsStore::validate_path("../secret.txt").is_err());
        assert!(VfsStore::validate_path("C:/Windows/win.ini").is_err());
        assert!(VfsStore::validate_path("COM1.txt").is_err());
        assert!(VfsStore::validate_path("LPT3").is_err());
        assert!(VfsStore::validate_path("task1/notes.md").is_ok());
        let (p, tid) = VfsStore::validate_path("./task12/notes.md").unwrap();
        assert_eq!(p, "task12/notes.md");
        assert_eq!(tid, 12);
    }

    #[test]
    fn test_vfs_patch_add_update_delete_atomic() {
        let dir = std::env::temp_dir().join(format!("opendive_vfs_test_{}", Uuid::new_v4().simple()));
        let mut store = VfsStore::load_from_dir(dir.clone());
        let patch = "*** Begin Patch\n*** Add File: task1/notes.md\n+Line A\n+Line B\n*** End Patch";
        let res = store.apply_patch(patch).unwrap();
        assert_eq!(res, vec!["added:task1/notes.md"]);
        assert_eq!(store.read_file("task1/notes.md").unwrap().contents, "Line A\nLine B");

        let upd = "*** Begin Patch\n*** Update File: task1/notes.md\n@@\n Line A\n-Line B\n+Line B updated\n+Line C\n*** End Patch";
        store.apply_patch(upd).unwrap();
        assert_eq!(
            store.read_file("task1/notes.md").unwrap().contents,
            "Line A\nLine B updated\nLine C"
        );

        let del = "*** Begin Patch\n*** Delete File: task1/notes.md\n*** End Patch";
        store.apply_patch(del).unwrap();
        assert!(store.read_file("task1/notes.md").is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_standing_context_skips_defaults_and_includes_edits() {
        let dir = std::env::temp_dir().join(format!("opendive_vfs_ctx_{}", Uuid::new_v4().simple()));
        let mut store = VfsStore::load_from_dir(dir.clone());
        assert!(store.build_standing_context(2000).is_none());

        store
            .write_file("memory.md", "# OpenDive Memory\n\nAlways reply on screen first.\n".to_string())
            .unwrap();
        let ctx = store.build_standing_context(2000).unwrap();
        assert!(ctx.contains("[memory.md]"));
        assert!(ctx.contains("Always reply on screen first."));
        assert!(!ctx.contains("[preferences.md]"));

        store.sync_native_task(42, Some("Reply on screen"), Some("active"));
        assert_eq!(store.working_title().as_deref(), Some("Reply on screen"));
        assert_eq!(store.list_tasks()[0].id, "task42");
        assert_eq!(store.list_tasks()[0].state, "active");

        store.sync_native_task(42, Some("Reply on screen"), Some("done"));
        assert_eq!(store.list_tasks()[0].state, "finished");

        store.delete_native_task(42);
        assert!(store.list_tasks().is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_handoff_memory_disk_sync_pin_and_standing_context() {
        let dir = std::env::temp_dir().join(format!(
            "opendive_vfs_handoff_{}",
            Uuid::new_v4().simple()
        ));
        let mut store = VfsStore::load_from_dir(dir.clone());

        // Pinning a task creates handoff_memory.md and deduplicates repeated pins
        let entry = store
            .append_pinned_handoff_task(
                901,
                "paused",
                "2027-01-02",
                "Migrate memory",
                "Carry habits to new account",
            )
            .unwrap();
        assert_eq!(entry.path, HANDOFF_MEMORY_PATH);
        assert!(entry.contents.contains("#901"));
        let entry_dup = store
            .append_pinned_handoff_task(
                901,
                "paused",
                "2027-01-02",
                "Migrate memory",
                "Carry habits to new account",
            )
            .unwrap();
        assert_eq!(entry_dup.contents.matches("#901").count(), 1);

        // Importing Markdown appends cleanly and appears in standing_context
        store
            .import_handoff_markdown(Some("user_memory.md"), "总是先用中文标注回复。", false)
            .unwrap();
        let ctx = store.build_standing_context(4000).unwrap();
        assert!(ctx.contains("[handoff_memory.md]"));
        assert!(ctx.contains("总是先用中文标注回复。"));
        assert!(ctx.contains("#901"));

        // External write to disk handoff_memory.md is picked up by sync_handoff_from_disk_if_newer
        let disk_path = store.handoff_disk_path();
        if let Some(ent) = store.ws.files.get_mut(HANDOFF_MEMORY_PATH) {
            ent.touched_unix = 1;
        }
        fs::write(&disk_path, "# Updated externally\nNew preference line\n").unwrap();
        assert!(store.sync_handoff_from_disk_if_newer());
        assert!(store
            .read_file(HANDOFF_MEMORY_PATH)
            .unwrap()
            .contents
            .contains("New preference line"));

        let _ = fs::remove_dir_all(dir);
    }
}
