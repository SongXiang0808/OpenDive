//! Zero-dependency embedded local HTTP/1.1 Management Panel server (`127.0.0.1`).
//! Provides CPA-style credential import, multi-account pool management, live quota checks,
//! OAuth refresh, runtime settings, and redacted log inspection.

use crate::core::accounts::{check_wham_usage, refresh_oauth_token, AppSettings, SharedAppState};
use crate::core::logx;
use crate::core::safety::{build_preview_audit_review, AuditDecision};
use crate::net::lora;
use crate::ui;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PANEL_HTML: &str = include_str!("panel.html");
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

pub async fn start_panel_server(
    state: Arc<SharedAppState>,
    preferred_port: u16,
) -> Result<String, String> {
    let mut bound = None;
    for attempt in 0..12 {
        match TcpListener::bind(("127.0.0.1", preferred_port)).await {
            Ok(l) => {
                bound = Some(l);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && attempt < 11 => {
                tokio::time::sleep(std::time::Duration::from_millis(120)).await;
            }
            Err(_) => break,
        }
    }
    let listener = match bound {
        Some(l) => l,
        None => TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| format!("Failed binding local management server: {}", e))?,
    };
    let port = listener
        .local_addr()
        .map_err(|e| format!("Failed reading listener address: {}", e))?
        .port();
    let url = format!("http://127.0.0.1:{}", port);
    if let Ok(mut g) = state.panel_url.lock() {
        *g = Some(url.clone());
    }
    logx::info("WEB", &format!("Management panel listening at {}", url));

    let state_loop = state.clone();
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _addr)) => {
                    let st = state_loop.clone();
                    tokio::spawn(async move {
                        let _ = handle_connection(stream, st).await;
                    });
                }
                Err(e) => {
                    logx::warn("WEB", &format!("Accept error: {}", e));
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
    });

    Ok(url)
}

pub fn open_in_browser(url: &str) {
    if let Err(err) = crate::platform::win32::open_url_in_default_browser(url) {
        logx::warn(
            "WEB",
            &format!("ShellExecuteW failed for {} ({}); falling back to rundll32", url, err),
        );
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let fallback_ok = std::process::Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .is_ok();
        if !fallback_ok {
            let _ = std::process::Command::new("explorer.exe").arg(url).spawn();
        }
    }
}

struct HttpRequest {
    method: String,
    path: String,
    query: String,
    host: Option<String>,
    origin: Option<String>,
    body: Vec<u8>,
}

async fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, ()> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end;

    loop {
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&buf) {
            header_end = pos;
            break;
        }
        if buf.len() > 64 * 1024 {
            return Err(());
        }
    }

    let head_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head_str.lines();
    let req_line = lines.next().ok_or(())?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or(())?.to_string();
    let raw_target = parts.next().ok_or(())?;
    let (path_s, query_s) = match raw_target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_target, ""),
    };
    let path = path_s.to_string();
    let query = query_s.to_string();

    let mut content_len = 0usize;
    let mut host = None;
    let mut origin = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match kl.as_str() {
                "content-length" => content_len = val.parse::<usize>().unwrap_or(0),
                "host" => host = Some(val.to_string()),
                "origin" => origin = Some(val.to_string()),
                _ => {}
            }
        }
    }
    if content_len > MAX_BODY_BYTES {
        return Err(());
    }

    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(content_len);
    if buf.len() > body_start {
        body.extend_from_slice(&buf[body_start..]);
    }
    while body.len() < content_len {
        let n = tokio::time::timeout(std::time::Duration::from_secs(10), stream.read(&mut chunk))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 {
            break;
        }
        let need = (content_len - body.len()).min(n);
        body.extend_from_slice(&chunk[..need]);
    }
    body.truncate(content_len);

    Ok(HttpRequest {
        method,
        path,
        query,
        host,
        origin,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn is_valid_local_host(host: Option<&str>) -> bool {
    let Some(h) = host else {
        return true;
    };
    let h = h.to_ascii_lowercase();
    h == "127.0.0.1"
        || h.starts_with("127.0.0.1:")
        || h == "localhost"
        || h.starts_with("localhost:")
}

fn is_valid_local_origin(origin: Option<&str>) -> bool {
    let Some(o) = origin else {
        return true;
    };
    let o = o.to_ascii_lowercase();
    o.starts_with("http://127.0.0.1:")
        || o.starts_with("http://localhost:")
        || o == "http://127.0.0.1"
        || o == "http://localhost"
}

async fn write_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) {
    let header = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Connection: close\r\n\r\n",
        status,
        reason,
        content_type,
        body.len()
    );
    let _ = stream.write_all(header.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
}

async fn write_json(stream: &mut TcpStream, status: u16, value: &Value) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "OK",
    };
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    write_response(
        stream,
        status,
        reason,
        "application/json; charset=utf-8",
        &bytes,
    )
    .await;
}

#[derive(Deserialize)]
struct ImportFileEntry {
    name: String,
    content: String,
}

#[derive(Deserialize)]
struct ImportPayload {
    raw: Option<String>,
    source: Option<String>,
    files: Option<Vec<ImportFileEntry>>,
}

#[derive(Deserialize)]
struct ScanPayload {
    custom_dir: Option<String>,
}

#[derive(Deserialize)]
struct TogglePayload {
    enabled: bool,
}

#[derive(Deserialize)]
struct SwitchAccountPayload {
    #[serde(default = "default_true_web")]
    reconnect: bool,
}

fn default_true_web() -> bool {
    true
}

#[derive(Deserialize)]
struct PinTaskPayload {
    id: u64,
    state: String,
    date: String,
    title: String,
    request: String,
}

#[derive(Deserialize)]
struct ImportHandoffMdPayload {
    source_name: Option<String>,
    markdown: Option<String>,
    files: Option<Vec<ImportFileEntry>>,
    #[serde(default)]
    replace: bool,
}

#[derive(Deserialize)]
struct HandoffDispatchPayload {
    #[serde(default = "default_true_web")]
    send_to_session: bool,
}

#[derive(Deserialize)]
struct LoraProbePayload {
    endpoint: Option<String>,
    api_key: Option<String>,
}

#[derive(Deserialize)]
struct ReviewDecisionPayload {
    decision: String,
}

#[derive(Deserialize)]
struct VfsWritePayload {
    path: String,
    contents: String,
}

#[derive(Deserialize)]
struct VfsPathPayload {
    path: String,
}

#[derive(Deserialize)]
struct VfsPatchPayload {
    patch: String,
}

#[derive(Deserialize)]
struct CanvasOpenPayload {
    id: Option<String>,
    title: Option<String>,
    width: Option<i32>,
    height: Option<i32>,
    background: Option<String>,
}

#[derive(Deserialize)]
struct FeedbackSubmitPayload {
    session_id: Option<String>,
    rating: Option<String>,
    note: String,
}

#[derive(Deserialize)]
struct UiActionPayload {
    action: String,
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn handle_connection(mut stream: TcpStream, state: Arc<SharedAppState>) -> Result<(), ()> {
    let req = read_http_request(&mut stream).await?;

    if !is_valid_local_host(req.host.as_deref()) || !is_valid_local_origin(req.origin.as_deref()) {
        write_json(
            &mut stream,
            403,
            &json!({ "error": "Forbidden host/origin" }),
        )
        .await;
        return Ok(());
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") | ("GET", "/management.html") | ("GET", "/index.html") => {
            write_response(
                &mut stream,
                200,
                "OK",
                "text/html; charset=utf-8",
                PANEL_HTML.as_bytes(),
            )
            .await;
        }
        ("GET", "/assets/fonts/InterVariable.woff2") => {
            write_response(
                &mut stream,
                200,
                "OK",
                "font/woff2",
                ui::render::INTER_VARIABLE_WOFF2,
            )
            .await;
        }
        ("GET", "/assets/fonts/JetBrainsMono-Regular.ttf") => {
            write_response(
                &mut stream,
                200,
                "OK",
                "font/ttf",
                ui::render::JB_MONO_REGULAR_TTF,
            )
            .await;
        }
        ("GET", "/assets/fonts/JetBrainsMono-Medium.ttf") => {
            write_response(
                &mut stream,
                200,
                "OK",
                "font/ttf",
                ui::render::JB_MONO_MEDIUM_TTF,
            )
            .await;
        }
        ("GET", "/api/overview") => {
            let (data_dir, settings_snap, account_labels) = {
                let store = state.store.lock().unwrap();
                let labels: Vec<(String, String)> = store
                    .list_public()
                    .into_iter()
                    .map(|a| (a.memory_key, a.label))
                    .collect();
                (store.data_dir().to_path_buf(), store.settings(), labels)
            };
            let task_memory_dir = data_dir.join("task_memory");
            let task_memory = crate::core::task_memory::inspect_all(&task_memory_dir);
            let official_skydive_dbs = crate::core::task_memory::discover_official_skydive_dbs();
            let memory_archives = crate::core::task_memory::list_all_memory_archives(
                &data_dir,
                settings_snap.official_skydive_db_path.as_deref(),
                settings_snap.official_skydive_account_key.as_deref(),
                &account_labels,
            );
            let payload = {
                let store = state.store.lock().unwrap();
                let live = state.live.lock().unwrap().clone();
                let panel_url = state.panel_url();
                let mut vfs = state.vfs.lock().unwrap();
                let _ = vfs.sync_handoff_from_disk_if_newer();
                let handoff_disk_path = vfs.handoff_disk_path().to_string_lossy().into_owned();
                let handoff_bytes = vfs
                    .read_file(crate::core::vfs::HANDOFF_MEMORY_PATH)
                    .map(|f| f.contents.len())
                    .unwrap_or(0);
                json!({
                    "panel_url": panel_url,
                    "data_dir": store.data_dir().to_string_lossy(),
                    "is_elevated": crate::platform::win32::is_current_process_elevated(),
                    "live": live,
                    "settings": store.settings(),
                    "accounts": store.list_public(),
                    "pending_reviews": state.reviews.list_pending(),
                    "audit_history": state.reviews.list_history(),
                    "vfs_files": vfs.list_files(None),
                    "tasks": vfs.list_tasks(),
                    "task_memory": task_memory,
                    "official_skydive_dbs": official_skydive_dbs,
                    "memory_archives": memory_archives,
                    "handoff_disk_path": handoff_disk_path,
                    "handoff_bytes": handoff_bytes,
                    "working_title": vfs.working_title(),
                    "recent_sessions": vfs.recent_sessions(),
                    "feedback": vfs.list_feedback(),
                    "canvases": ui::canvas::canvas_manager().list_json()["canvases"],
                    "annotations": ui::overlay::overlay().summary(),
                })
            };
            write_json(&mut stream, 200, &payload).await;
        }
        ("POST", "/api/reviews/preview") => {
            let rev = build_preview_audit_review();
            let id = state.reviews.post_async_review(rev);
            write_json(&mut stream, 200, &json!({ "id": id, "pending_reviews": state.reviews.list_pending() })).await;
        }
        ("POST", path) if path.starts_with("/api/reviews/") && path.ends_with("/decide") => {
            let id = &path["/api/reviews/".len()..path.len() - "/decide".len()];
            match serde_json::from_slice::<ReviewDecisionPayload>(&req.body) {
                Ok(p) => {
                    let dec = match p.decision.as_str() {
                        "approved_once" | "approve" | "allow" => AuditDecision::ApprovedOnce,
                        "approved_session" | "trust" => AuditDecision::ApprovedSession,
                        "alternative" => AuditDecision::AlternativeAccepted,
                        "cancelled" | "cancel" => AuditDecision::Cancelled,
                        _ => AuditDecision::Denied,
                    };
                    let ok = state.reviews.resolve(id, dec, "web_panel");
                    write_json(
                        &mut stream,
                        200,
                        &json!({
                            "resolved": ok,
                            "pending_reviews": state.reviews.list_pending(),
                            "audit_history": state.reviews.list_history(),
                        }),
                    )
                    .await;
                }
                Err(e) => write_json(&mut stream, 400, &json!({ "error": e.to_string() })).await,
            }
        }
        ("GET", "/api/vfs/read") => {
            let path = query_param(&req.query, "path").unwrap_or_default();
            let res = {
                let mut vfs = state.vfs.lock().unwrap();
                if path.trim().eq_ignore_ascii_case(crate::core::vfs::HANDOFF_MEMORY_PATH) {
                    let _ = vfs.sync_handoff_from_disk_if_newer();
                }
                vfs.read_file(&path)
            };
            match res {
                Ok(entry) => write_json(&mut stream, 200, &json!({ "file": entry })).await,
                Err(e) => write_json(&mut stream, 404, &json!({ "error": e })).await,
            }
        }
        ("POST", "/api/vfs/write") => match serde_json::from_slice::<VfsWritePayload>(&req.body) {
            Ok(p) => {
                let res = state.vfs.lock().unwrap().write_file(&p.path, p.contents);
                match res {
                    Ok(entry) => {
                        let files = state.vfs.lock().unwrap().list_files(None);
                        write_json(&mut stream, 200, &json!({ "file": entry, "vfs_files": files })).await;
                    }
                    Err(e) => write_json(&mut stream, 400, &json!({ "error": e })).await,
                }
            }
            Err(e) => write_json(&mut stream, 400, &json!({ "error": e.to_string() })).await,
        },
        ("POST", "/api/vfs/patch") => match serde_json::from_slice::<VfsPatchPayload>(&req.body) {
            Ok(p) => {
                let res = state.vfs.lock().unwrap().apply_patch(&p.patch);
                match res {
                    Ok(changes) => {
                        let files = state.vfs.lock().unwrap().list_files(None);
                        write_json(&mut stream, 200, &json!({ "changes": changes, "vfs_files": files })).await;
                    }
                    Err(e) => write_json(&mut stream, 400, &json!({ "error": e })).await,
                }
            }
            Err(e) => write_json(&mut stream, 400, &json!({ "error": e.to_string() })).await,
        },
        ("POST", "/api/vfs/delete") => match serde_json::from_slice::<VfsPathPayload>(&req.body) {
            Ok(p) => {
                let res = state.vfs.lock().unwrap().delete_file(&p.path);
                match res {
                    Ok(_) => {
                        let files = state.vfs.lock().unwrap().list_files(None);
                        write_json(&mut stream, 200, &json!({ "deleted": true, "vfs_files": files })).await;
                    }
                    Err(e) => write_json(&mut stream, 400, &json!({ "error": e })).await,
                }
            }
            Err(e) => write_json(&mut stream, 400, &json!({ "error": e.to_string() })).await,
        },
        ("POST", "/api/vfs/reset-memory") => {
            let res = state.vfs.lock().unwrap().reset_memory();
            let mem_dir = state.store.lock().unwrap().data_dir().join("task_memory");
            let task_memory = crate::core::task_memory::inspect_all(&mem_dir);
            match res {
                Ok(_) => {
                    let payload = {
                        let vfs = state.vfs.lock().unwrap();
                        json!({
                            "reset": true,
                            "vfs_files": vfs.list_files(None),
                            "tasks": vfs.list_tasks(),
                            "task_memory": task_memory,
                        })
                    };
                    write_json(&mut stream, 200, &payload).await;
                }
                Err(e) => write_json(&mut stream, 500, &json!({ "error": e })).await,
            }
        }
        ("POST", "/api/task-memory/reset") => {
            let mem_dir = state.store.lock().unwrap().data_dir().join("task_memory");
            match crate::core::task_memory::reset_all(&mem_dir) {
                Ok(removed) => {
                    let task_memory = crate::core::task_memory::inspect_all(&mem_dir);
                    let locked = removed == 0 && task_memory.archive_count > 0;
                    write_json(
                        &mut stream,
                        200,
                        &json!({
                            "removed": removed,
                            "locked": locked,
                            "task_memory": task_memory,
                        }),
                    )
                    .await;
                }
                Err(e) => write_json(&mut stream, 500, &json!({ "error": e })).await,
            }
        }
        ("GET", "/api/memory/inherited-tasks") => {
            let source_q = query_param(&req.query, "source");
            let q = query_param(&req.query, "q");
            let limit = query_param(&req.query, "limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(80)
                .clamp(1, 300);
            let (data_dir, settings_snap, labels) = {
                let store = state.store.lock().unwrap();
                let l: Vec<(String, String)> = store
                    .list_public()
                    .into_iter()
                    .map(|a| (a.memory_key, a.label))
                    .collect();
                (store.data_dir().to_path_buf(), store.settings(), l)
            };
            let archives = crate::core::task_memory::list_all_memory_archives(
                &data_dir,
                settings_snap.official_skydive_db_path.as_deref(),
                settings_snap.official_skydive_account_key.as_deref(),
                &labels,
            );
            let chosen_id = source_q
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "auto")
                .or_else(|| {
                    settings_snap
                        .memory_source_account_key
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && *s != "auto")
                });
            let chosen = chosen_id
                .and_then(|sid| {
                    archives.iter().find(|a| {
                        a.source_id == sid || a.account_key.as_deref() == Some(sid)
                    })
                })
                .or_else(|| archives.first());
            match chosen {
                Some(arch) => {
                    match crate::core::task_memory::extract_plaintext_tasks_from_db(
                        std::path::Path::new(&arch.path),
                        limit,
                        q.as_deref(),
                    ) {
                        Ok(tasks) => {
                            write_json(
                                &mut stream,
                                200,
                                &json!({
                                    "source": arch,
                                    "tasks": tasks,
                                }),
                            )
                            .await;
                        }
                        Err(e) => write_json(&mut stream, 500, &json!({ "error": e })).await,
                    }
                }
                None => {
                    write_json(
                        &mut stream,
                        200,
                        &json!({ "source": null, "tasks": [] }),
                    )
                    .await;
                }
            }
        }
        ("POST", "/api/memory/handoff/pin-task") => {
            match serde_json::from_slice::<PinTaskPayload>(&req.body) {
                Ok(p) => {
                    let res = {
                        let mut vfs = state.vfs.lock().unwrap();
                        vfs.append_pinned_handoff_task(
                            p.id,
                            &p.state,
                            &p.date,
                            &p.title,
                            &p.request,
                        )
                        .map(|f| (f, vfs.list_files(None)))
                    };
                    match res {
                        Ok((file, vfs_files)) => {
                            write_json(
                                &mut stream,
                                200,
                                &json!({ "ok": true, "file": file, "vfs_files": vfs_files }),
                            )
                            .await;
                        }
                        Err(e) => write_json(&mut stream, 400, &json!({ "error": e })).await,
                    }
                }
                Err(e) => write_json(&mut stream, 400, &json!({ "error": e.to_string() })).await,
            }
        }
        ("POST", "/api/memory/handoff/import-md") => {
            match serde_json::from_slice::<ImportHandoffMdPayload>(&req.body) {
                Ok(p) => {
                    let res = {
                        let mut vfs = state.vfs.lock().unwrap();
                        let mut last_file = None;
                        let mut err = None;
                        let mut first = true;
                        if let Some(files) = p.files {
                            for f in files {
                                match vfs.import_handoff_markdown(
                                    Some(&f.name),
                                    &f.content,
                                    p.replace && first,
                                ) {
                                    Ok(ent) => {
                                        last_file = Some(ent);
                                        first = false;
                                    }
                                    Err(e) => {
                                        err = Some(e);
                                        break;
                                    }
                                }
                            }
                        }
                        if err.is_none() {
                            if let Some(md) = p.markdown.filter(|s| !s.trim().is_empty()) {
                                match vfs.import_handoff_markdown(
                                    p.source_name.as_deref(),
                                    &md,
                                    p.replace && first,
                                ) {
                                    Ok(ent) => last_file = Some(ent),
                                    Err(e) => err = Some(e),
                                }
                            }
                        }
                        match (err, last_file) {
                            (Some(e), _) => Err(e),
                            (None, Some(f)) => Ok((f, vfs.list_files(None))),
                            (None, None) => Err("No Markdown content provided.".to_string()),
                        }
                    };
                    match res {
                        Ok((file, vfs_files)) => {
                            write_json(
                                &mut stream,
                                200,
                                &json!({ "ok": true, "file": file, "vfs_files": vfs_files }),
                            )
                            .await;
                        }
                        Err(e) => write_json(&mut stream, 400, &json!({ "error": e })).await,
                    }
                }
                Err(e) => write_json(&mut stream, 400, &json!({ "error": e.to_string() })).await,
            }
        }
        ("POST", "/api/memory/handoff/extract") => {
            let payload: HandoffDispatchPayload = serde_json::from_slice(&req.body)
                .unwrap_or(HandoffDispatchPayload {
                    send_to_session: true,
                });
            let handoff_path = {
                let vfs = state.vfs.lock().unwrap();
                vfs.handoff_disk_path()
            };
            let prompt = crate::core::task_memory::build_extract_handoff_prompt(&handoff_path);
            if payload.send_to_session {
                state.push_prompt_inject(prompt.clone());
            }
            write_json(
                &mut stream,
                200,
                &json!({
                    "ok": true,
                    "dispatched": payload.send_to_session,
                    "handoff_disk_path": handoff_path.to_string_lossy(),
                    "prompt": prompt,
                }),
            )
            .await;
        }
        ("POST", "/api/memory/handoff/hydrate") => {
            let payload: HandoffDispatchPayload = serde_json::from_slice(&req.body)
                .unwrap_or(HandoffDispatchPayload {
                    send_to_session: true,
                });
            let standing_vfs = {
                let mut vfs = state.vfs.lock().unwrap();
                let _ = vfs.sync_handoff_from_disk_if_newer();
                vfs.build_standing_context(6000)
            };
            let (data_dir, settings_snap, active_key) = {
                let store = state.store.lock().unwrap();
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
                write_json(
                    &mut stream,
                    400,
                    &json!({ "error": "没有可同步的共享记忆或原账号任务记录，请先提取或编辑 handoff_memory.md。" }),
                )
                .await;
                return Ok(());
            }

            let prompt = crate::core::task_memory::build_hydrate_native_memory_prompt(
                standing_vfs.as_deref(),
                inherited_brief.as_deref(),
            );
            if payload.send_to_session {
                state.push_prompt_inject(prompt.clone());
            }
            write_json(
                &mut stream,
                200,
                &json!({
                    "ok": true,
                    "dispatched": payload.send_to_session,
                    "has_standing_vfs": standing_vfs.is_some(),
                    "has_inherited_tasks": inherited_brief.is_some(),
                    "prompt": prompt,
                }),
            )
            .await;
        }
        ("POST", "/api/canvases/open") => {
            let p: CanvasOpenPayload = serde_json::from_slice(&req.body).unwrap_or(CanvasOpenPayload {
                id: None,
                title: None,
                width: None,
                height: None,
                background: None,
            });
            let doc = ui::canvas::canvas_manager().open_or_update(
                p.id.as_deref(),
                p.title.as_deref(),
                p.width.unwrap_or(620),
                p.height.unwrap_or(440),
                p.background.as_deref(),
            );
            write_json(
                &mut stream,
                200,
                &json!({ "canvas": doc, "canvases": ui::canvas::canvas_manager().list_json()["canvases"] }),
            )
            .await;
        }
        (method, path) if path.starts_with("/api/canvases/") => {
            let rest = &path["/api/canvases/".len()..];
            let mut segs = rest.split('/');
            let cid = segs.next().unwrap_or("");
            let act = segs.next();
            match (method, act) {
                ("DELETE", None) => {
                    let ok = ui::canvas::canvas_manager().close_canvas(cid);
                    write_json(&mut stream, 200, &json!({ "closed": ok, "canvases": ui::canvas::canvas_manager().list_json()["canvases"] })).await;
                }
                ("POST", Some("clear")) => {
                    let ok = ui::canvas::canvas_manager().clear_canvas(cid);
                    write_json(&mut stream, 200, &json!({ "cleared": ok, "canvases": ui::canvas::canvas_manager().list_json()["canvases"] })).await;
                }
                ("POST", Some("save")) => match ui::canvas::canvas_manager().save_canvas_copy(cid) {
                    Ok(saved_path) => write_json(&mut stream, 200, &json!({ "path": saved_path })).await,
                    Err(e) => write_json(&mut stream, 400, &json!({ "error": e })).await,
                },
                _ => write_json(&mut stream, 404, &json!({ "error": "Unknown canvas action" })).await,
            }
        }
        ("POST", "/api/annotations/clear") => {
            ui::overlay::overlay().clear_annotations();
            write_json(&mut stream, 200, &json!({ "cleared": true, "annotations": ui::overlay::overlay().summary() })).await;
        }
        ("POST", "/api/feedback") => match serde_json::from_slice::<FeedbackSubmitPayload>(&req.body) {
            Ok(p) => {
                let res = state.vfs.lock().unwrap().submit_feedback(
                    p.session_id.unwrap_or_default(),
                    p.rating.unwrap_or_else(|| "good".to_string()),
                    p.note,
                );
                match res {
                    Ok(entry) => {
                        let list = state.vfs.lock().unwrap().list_feedback();
                        write_json(&mut stream, 200, &json!({ "entry": entry, "feedback": list })).await;
                    }
                    Err(e) => write_json(&mut stream, 400, &json!({ "error": e })).await,
                }
            }
            Err(e) => write_json(&mut stream, 400, &json!({ "error": e.to_string() })).await,
        },
        ("POST", "/api/ui/action") => match serde_json::from_slice::<UiActionPayload>(&req.body) {
            Ok(p) => {
                state.push_ui_action(p.action);
                write_json(&mut stream, 200, &json!({ "queued": true })).await;
            }
            Err(e) => write_json(&mut stream, 400, &json!({ "error": e.to_string() })).await,
        },
        ("POST", "/api/accounts/import") => {
            let parsed: Result<ImportPayload, _> = serde_json::from_slice(&req.body);
            match parsed {
                Ok(p) => {
                    let (total, accounts) = {
                        let mut total = crate::core::accounts::ImportSummary::default();
                        let mut store = state.store.lock().unwrap();
                        if let Some(files) = p.files {
                            for f in files {
                                let src = format!("file:{}", f.name);
                                let sub = store.import_raw_text(&f.content, &src);
                                total.imported += sub.imported;
                                total.updated += sub.updated;
                                total.skipped += sub.skipped;
                                for w in sub.warnings {
                                    total.warnings.push(format!("{}: {}", f.name, w));
                                }
                            }
                        }
                        if let Some(raw) = p.raw.filter(|s| !s.trim().is_empty()) {
                            let src = p.source.unwrap_or_else(|| "paste".to_string());
                            let sub = store.import_raw_text(&raw, &src);
                            total.imported += sub.imported;
                            total.updated += sub.updated;
                            total.skipped += sub.skipped;
                            total.warnings.extend(sub.warnings);
                        }
                        let accounts = store.list_public();
                        (total, accounts)
                    };
                    write_json(
                        &mut stream,
                        200,
                        &json!({ "summary": total, "accounts": accounts }),
                    )
                    .await;
                }
                Err(e) => {
                    write_json(
                        &mut stream,
                        400,
                        &json!({ "error": format!("Invalid request body: {}", e) }),
                    )
                    .await;
                }
            }
        }
        ("POST", "/api/accounts/scan") => {
            let payload: ScanPayload =
                serde_json::from_slice(&req.body).unwrap_or(ScanPayload { custom_dir: None });
            let (summary, accounts) = {
                let mut store = state.store.lock().unwrap();
                let s = store.scan_local_credentials(payload.custom_dir.as_deref());
                let a = store.list_public();
                (s, a)
            };
            write_json(
                &mut stream,
                200,
                &json!({ "summary": summary, "accounts": accounts }),
            )
            .await;
        }
        ("POST", "/api/accounts/check-all") => {
            let ids: Vec<String> = {
                let store = state.store.lock().unwrap();
                store
                    .list_public()
                    .into_iter()
                    .filter(|a| a.enabled)
                    .map(|a| a.id)
                    .collect()
            };
            let mut checked = 0usize;
            let mut errors = Vec::new();
            for id in ids {
                match check_single_account(&state, &id).await {
                    Ok(_) => checked += 1,
                    Err(e) => errors.push(format!("{}: {}", id, e)),
                }
            }
            let accounts = state.store.lock().unwrap().list_public();
            write_json(
                &mut stream,
                200,
                &json!({ "checked": checked, "errors": errors, "accounts": accounts }),
            )
            .await;
        }
        ("POST", "/api/settings") => match serde_json::from_slice::<AppSettings>(&req.body) {
            Ok(mut next) => {
                let res = {
                    let mut store = state.store.lock().unwrap();
                    if next.share_official_skydive_db
                        && next
                            .official_skydive_account_key
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .is_none()
                    {
                        if let Some(acct) = store.select_candidates().into_iter().next() {
                            next.official_skydive_account_key = Some(
                                crate::core::task_memory::namespace_for_auth(&acct.to_codex_auth()),
                            );
                        }
                    }
                    store.update_settings(next)
                };
                match res {
                    Ok(saved) => {
                        let official_skydive_dbs =
                            crate::core::task_memory::discover_official_skydive_dbs();
                        write_json(
                            &mut stream,
                            200,
                            &json!({
                                "settings": saved,
                                "official_skydive_dbs": official_skydive_dbs,
                            }),
                        )
                        .await
                    }
                    Err(e) => write_json(&mut stream, 500, &json!({ "error": e })).await,
                }
            }
            Err(e) => {
                write_json(
                    &mut stream,
                    400,
                    &json!({ "error": format!("Invalid settings JSON: {}", e) }),
                )
                .await;
            }
        },
        ("POST", "/api/lora/probe") => {
            let parsed: LoraProbePayload =
                serde_json::from_slice(&req.body).unwrap_or(LoraProbePayload {
                    endpoint: None,
                    api_key: None,
                });
            let (ep, key, px) = {
                let s = state.store.lock().unwrap().settings();
                let ep = parsed
                    .endpoint
                    .filter(|x| !x.trim().is_empty())
                    .or(s.lora_endpoint)
                    .unwrap_or_default();
                let key = parsed
                    .api_key
                    .filter(|x| !x.trim().is_empty())
                    .or(s.lora_api_key);
                (ep, key, s.proxy_override)
            };
            match lora::probe_lora_health(&ep, key.as_deref(), px.as_deref()).await {
                Ok(h) => write_json(&mut stream, 200, &json!({ "health": h })).await,
                Err(e) => write_json(&mut stream, 400, &json!({ "error": e })).await,
            }
        }
        ("GET", "/api/logs") => {
            let raw = std::fs::read_to_string(logx::log_path()).unwrap_or_default();
            let lines: Vec<&str> = raw.lines().rev().take(120).collect();
            let tail: String = lines.into_iter().rev().collect::<Vec<&str>>().join("\n");
            write_json(
                &mut stream,
                200,
                &json!({ "path": logx::log_path(), "tail": tail }),
            )
            .await;
        }
        (method, path) if path.starts_with("/api/accounts/") => {
            let rest = &path["/api/accounts/".len()..];
            let mut segs = rest.split('/');
            let id = segs.next().unwrap_or("");
            let action = segs.next();
            if id.is_empty() {
                write_json(&mut stream, 404, &json!({ "error": "Missing account id" })).await;
                return Ok(());
            }

            match (method, action) {
                ("DELETE", None) => {
                    let res = {
                        let mut store = state.store.lock().unwrap();
                        store.delete_account(id).map(|_| store.list_public())
                    };
                    match res {
                        Ok(accounts) => {
                            write_json(&mut stream, 200, &json!({ "accounts": accounts })).await
                        }
                        Err(e) => write_json(&mut stream, 404, &json!({ "error": e })).await,
                    }
                }
                ("POST", Some("activate")) => {
                    let res = {
                        let mut store = state.store.lock().unwrap();
                        store.set_active(id).map(|_| store.list_public())
                    };
                    match res {
                        Ok(accounts) => {
                            write_json(&mut stream, 200, &json!({ "accounts": accounts })).await
                        }
                        Err(e) => write_json(&mut stream, 404, &json!({ "error": e })).await,
                    }
                }
                ("POST", Some("switch")) => {
                    let p: SwitchAccountPayload = serde_json::from_slice(&req.body)
                        .unwrap_or(SwitchAccountPayload { reconnect: true });
                    let res = {
                        let mut store = state.store.lock().unwrap();
                        store.switch_active(id).map(|switched| {
                            let label = store
                                .display_label_for(&switched.id)
                                .unwrap_or_else(|| switched.display_name());
                            let accounts = store.list_public();
                            let settings = store.settings();
                            (label, accounts, settings)
                        })
                    };
                    match res {
                        Ok((label, accounts, settings)) => {
                            logx::info(
                                "ACCT",
                                &format!(
                                    "1-click account switch -> {} (reconnect={}, inherit_memory={})",
                                    label, p.reconnect, settings.inherit_memory_on_switch
                                ),
                            );
                            if p.reconnect {
                                state.push_ui_action("reconnect_active_account");
                            }
                            write_json(
                                &mut stream,
                                200,
                                &json!({
                                    "ok": true,
                                    "switched_to": label,
                                    "reconnecting": p.reconnect,
                                    "accounts": accounts,
                                    "settings": settings,
                                }),
                            )
                            .await
                        }
                        Err(e) => write_json(&mut stream, 404, &json!({ "error": e })).await,
                    }
                }
                ("POST", Some("toggle")) => {
                    match serde_json::from_slice::<TogglePayload>(&req.body) {
                        Ok(t) => {
                            let res = {
                                let mut store = state.store.lock().unwrap();
                                store
                                    .set_enabled(id, t.enabled)
                                    .map(|_| store.list_public())
                            };
                            match res {
                                Ok(accounts) => {
                                    write_json(&mut stream, 200, &json!({ "accounts": accounts }))
                                        .await
                                }
                                Err(e) => {
                                    write_json(&mut stream, 404, &json!({ "error": e })).await
                                }
                            }
                        }
                        Err(e) => {
                            write_json(&mut stream, 400, &json!({ "error": e.to_string() })).await;
                        }
                    }
                }
                ("POST", Some("refresh")) => match refresh_single_account(&state, id).await {
                    Ok(_) => {
                        let accounts = state.store.lock().unwrap().list_public();
                        write_json(&mut stream, 200, &json!({ "accounts": accounts })).await;
                    }
                    Err(e) => write_json(&mut stream, 400, &json!({ "error": e })).await,
                },
                ("POST", Some("check")) => match check_single_account(&state, id).await {
                    Ok(_) => {
                        let accounts = state.store.lock().unwrap().list_public();
                        write_json(&mut stream, 200, &json!({ "accounts": accounts })).await;
                    }
                    Err(e) => {
                        let accounts = state.store.lock().unwrap().list_public();
                        write_json(
                            &mut stream,
                            400,
                            &json!({ "error": e, "accounts": accounts }),
                        )
                        .await;
                    }
                },
                _ => {
                    write_json(&mut stream, 404, &json!({ "error": "Unknown route" })).await;
                }
            }
        }
        _ => {
            write_json(&mut stream, 404, &json!({ "error": "Not Found" })).await;
        }
    }

    Ok(())
}

async fn refresh_single_account(state: &Arc<SharedAppState>, id: &str) -> Result<(), String> {
    let (rt, proxy_override) = {
        let store = state.store.lock().unwrap();
        let acct = store
            .get_account(id)
            .ok_or_else(|| "Account not found".to_string())?;
        let rt = acct
            .refresh_token
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "This account does not contain a refresh_token".to_string())?;
        (rt, store.settings().proxy_override)
    };

    match refresh_oauth_token(&rt, proxy_override.as_deref()).await {
        Ok((new_at, new_rt, new_id)) => {
            let mut store = state.store.lock().unwrap();
            store.apply_refreshed_tokens(id, new_at, new_rt, new_id)?;
            Ok(())
        }
        Err(e) => {
            if let Ok(mut store) = state.store.lock() {
                store.mark_error(id, &e);
            }
            Err(e)
        }
    }
}

async fn check_single_account(state: &Arc<SharedAppState>, id: &str) -> Result<(), String> {
    let (mut acct, auto_refresh, proxy_override) = {
        let store = state.store.lock().unwrap();
        let a = store
            .get_account(id)
            .ok_or_else(|| "Account not found".to_string())?;
        let st = store.settings();
        (a, st.auto_refresh, st.proxy_override)
    };

    if acct.access_token.is_empty() && auto_refresh && acct.refresh_token.is_some() {
        refresh_single_account(state, id).await?;
        acct = state
            .store
            .lock()
            .unwrap()
            .get_account(id)
            .ok_or_else(|| "Account not found".to_string())?;
    }

    match check_wham_usage(&acct.to_codex_auth(), proxy_override.as_deref()).await {
        Ok(res) => {
            let mut store = state.store.lock().unwrap();
            store.apply_quota(id, res.quota, res.plan_type, res.email, res.account_id)?;
            Ok(())
        }
        Err((401, msg)) if auto_refresh && acct.refresh_token.is_some() => {
            logx::info("ACCT", &format!("401 on usage check ({}), refreshing…", id));
            refresh_single_account(state, id).await?;
            let updated = state
                .store
                .lock()
                .unwrap()
                .get_account(id)
                .ok_or_else(|| "Account not found".to_string())?;
            match check_wham_usage(&updated.to_codex_auth(), proxy_override.as_deref()).await {
                Ok(res) => {
                    let mut store = state.store.lock().unwrap();
                    store.apply_quota(id, res.quota, res.plan_type, res.email, res.account_id)?;
                    Ok(())
                }
                Err((_, e2)) => {
                    if let Ok(mut store) = state.store.lock() {
                        store.mark_error(id, &e2);
                    }
                    Err(format!("{} (after refresh: {})", msg, e2))
                }
            }
        }
        Err((429, msg)) => {
            if let Ok(mut store) = state.store.lock() {
                store.mark_rate_limited(id, &msg);
            }
            Err(msg)
        }
        Err((_, msg)) => {
            if let Ok(mut store) = state.store.lock() {
                store.mark_error(id, &msg);
            }
            Err(msg)
        }
    }
}
