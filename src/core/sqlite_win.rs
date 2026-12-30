//! Zero-dependency dynamic FFI wrapper around Windows inbox `winsqlite3.dll` (SQLite 3 WAL).
//!
//! Uses `libloading` (already in `Cargo.toml`) to bind `C:\Windows\System32\winsqlite3.dll`
//! at runtime so OpenDive achieves official-Skydive-grade ACID WAL storage (`O(1)` incremental
//! commits, 250k+ indexed history items, zero full-file rewrites) without adding crates.

use libloading::Library;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::path::Path;
use std::ptr;
use std::sync::OnceLock;

pub const SQLITE_OK: c_int = 0;
pub const SQLITE_ROW: c_int = 100;
pub const SQLITE_DONE: c_int = 101;
pub const SQLITE_NULL: c_int = 5;

pub const SQLITE_OPEN_READONLY: c_int = 0x0000_0001;
pub const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
pub const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;

pub const SQLITE_CHECKPOINT_PASSIVE: c_int = 0;
const SQLITE_TRANSIENT: isize = -1;

type FnOpenV2 = unsafe extern "C" fn(*const c_char, *mut *mut c_void, c_int, *const c_char) -> c_int;
type FnCloseV2 = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnExec = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_void,
    *mut c_void,
    *mut *mut c_char,
) -> c_int;
type FnFree = unsafe extern "C" fn(*mut c_void);
type FnErrmsg = unsafe extern "C" fn(*mut c_void) -> *const c_char;
type FnBusyTimeout = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type FnChanges = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnPrepareV2 =
    unsafe extern "C" fn(*mut c_void, *const c_char, c_int, *mut *mut c_void, *mut *const c_char) -> c_int;
type FnStep = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnFinalize = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnReset = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnClearBindings = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnBindText = unsafe extern "C" fn(*mut c_void, c_int, *const c_char, c_int, isize) -> c_int;
type FnBindBlob = unsafe extern "C" fn(*mut c_void, c_int, *const c_void, c_int, isize) -> c_int;
type FnBindInt64 = unsafe extern "C" fn(*mut c_void, c_int, i64) -> c_int;
type FnBindDouble = unsafe extern "C" fn(*mut c_void, c_int, f64) -> c_int;
type FnBindNull = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type FnColumnText = unsafe extern "C" fn(*mut c_void, c_int) -> *const u8;
type FnColumnBlob = unsafe extern "C" fn(*mut c_void, c_int) -> *const u8;
type FnColumnBytes = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type FnColumnInt64 = unsafe extern "C" fn(*mut c_void, c_int) -> i64;
type FnColumnType = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type FnWalCheckpointV2 =
    unsafe extern "C" fn(*mut c_void, *const c_char, c_int, *mut c_int, *mut c_int) -> c_int;

struct SqliteApi {
    _lib: Library,
    open_v2: FnOpenV2,
    close_v2: FnCloseV2,
    exec: FnExec,
    free: FnFree,
    errmsg: FnErrmsg,
    busy_timeout: FnBusyTimeout,
    changes: FnChanges,
    prepare_v2: FnPrepareV2,
    step: FnStep,
    finalize: FnFinalize,
    reset: FnReset,
    clear_bindings: FnClearBindings,
    bind_text: FnBindText,
    bind_blob: FnBindBlob,
    bind_int64: FnBindInt64,
    bind_double: FnBindDouble,
    bind_null: FnBindNull,
    column_text: FnColumnText,
    column_blob: FnColumnBlob,
    column_bytes: FnColumnBytes,
    column_int64: FnColumnInt64,
    column_type: FnColumnType,
    wal_checkpoint_v2: Option<FnWalCheckpointV2>,
}

// SAFETY: SQLite C function pointers are process-global immutable symbols from the loaded DLL.
unsafe impl Send for SqliteApi {}
unsafe impl Sync for SqliteApi {}

static SQLITE_API: OnceLock<Result<SqliteApi, String>> = OnceLock::new();

unsafe fn load_sym<T: Copy>(lib: &Library, name: &[u8]) -> Result<T, String> {
    lib.get::<T>(name)
        .map(|s| *s)
        .map_err(|e| {
            let label = String::from_utf8_lossy(name).trim_end_matches('\0').to_string();
            format!("Missing winsqlite3 symbol {}: {}", label, e)
        })
}

fn api() -> Result<&'static SqliteApi, String> {
    SQLITE_API
        .get_or_init(|| unsafe {
            let lib = Library::new(r"C:\Windows\System32\winsqlite3.dll")
                .or_else(|_| Library::new("winsqlite3.dll"))
                .map_err(|e| format!("Failed loading winsqlite3.dll: {}", e))?;
            let open_v2 = load_sym(&lib, b"sqlite3_open_v2\0")?;
            let close_v2 = load_sym(&lib, b"sqlite3_close_v2\0")?;
            let exec = load_sym(&lib, b"sqlite3_exec\0")?;
            let free = load_sym(&lib, b"sqlite3_free\0")?;
            let errmsg = load_sym(&lib, b"sqlite3_errmsg\0")?;
            let busy_timeout = load_sym(&lib, b"sqlite3_busy_timeout\0")?;
            let changes = load_sym(&lib, b"sqlite3_changes\0")?;
            let prepare_v2 = load_sym(&lib, b"sqlite3_prepare_v2\0")?;
            let step = load_sym(&lib, b"sqlite3_step\0")?;
            let finalize = load_sym(&lib, b"sqlite3_finalize\0")?;
            let reset = load_sym(&lib, b"sqlite3_reset\0")?;
            let clear_bindings = load_sym(&lib, b"sqlite3_clear_bindings\0")?;
            let bind_text = load_sym(&lib, b"sqlite3_bind_text\0")?;
            let bind_blob = load_sym(&lib, b"sqlite3_bind_blob\0")?;
            let bind_int64 = load_sym(&lib, b"sqlite3_bind_int64\0")?;
            let bind_double = load_sym(&lib, b"sqlite3_bind_double\0")?;
            let bind_null = load_sym(&lib, b"sqlite3_bind_null\0")?;
            let column_text = load_sym(&lib, b"sqlite3_column_text\0")?;
            let column_blob = load_sym(&lib, b"sqlite3_column_blob\0")?;
            let column_bytes = load_sym(&lib, b"sqlite3_column_bytes\0")?;
            let column_int64 = load_sym(&lib, b"sqlite3_column_int64\0")?;
            let column_type = load_sym(&lib, b"sqlite3_column_type\0")?;
            let wal_checkpoint_v2 = load_sym(&lib, b"sqlite3_wal_checkpoint_v2\0").ok();
            Ok(SqliteApi {
                _lib: lib,
                open_v2,
                close_v2,
                exec,
                free,
                errmsg,
                busy_timeout,
                changes,
                prepare_v2,
                step,
                finalize,
                reset,
                clear_bindings,
                bind_text,
                bind_blob,
                bind_int64,
                bind_double,
                bind_null,
                column_text,
                column_blob,
                column_bytes,
                column_int64,
                column_type,
                wal_checkpoint_v2,
            })
        })
        .as_ref()
        .map_err(|e| e.clone())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepResult {
    Row,
    Done,
}

pub struct SqliteConn {
    api: &'static SqliteApi,
    raw: *mut c_void,
}

// SAFETY: Each SqliteConn is exclusively owned by a single session/caller and never shared across threads concurrently.
unsafe impl Send for SqliteConn {}

impl SqliteConn {
    pub fn open_rw(path: &Path) -> Result<Self, String> {
        Self::open_with_flags(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, 5000)
    }

    pub fn open_ro(path: &Path) -> Result<Self, String> {
        Self::open_with_flags(path, SQLITE_OPEN_READONLY, 1000)
    }

    fn open_with_flags(path: &Path, flags: c_int, busy_ms: c_int) -> Result<Self, String> {
        let api = api()?;
        let path_str = path.to_string_lossy();
        let c_path =
            CString::new(path_str.as_ref()).map_err(|_| "Invalid NUL in SQLite path".to_string())?;
        let mut raw: *mut c_void = ptr::null_mut();
        let rc = unsafe { (api.open_v2)(c_path.as_ptr(), &mut raw, flags, ptr::null()) };
        if rc != SQLITE_OK || raw.is_null() {
            let msg = if !raw.is_null() {
                let err = unsafe { read_errmsg(api, raw) };
                unsafe { (api.close_v2)(raw) };
                err
            } else {
                format!("sqlite3_open_v2 failed (rc={})", rc)
            };
            return Err(msg);
        }
        unsafe {
            (api.busy_timeout)(raw, busy_ms);
        }
        Ok(Self { api, raw })
    }

    pub fn exec(&self, sql: &str) -> Result<(), String> {
        let c_sql = CString::new(sql).map_err(|_| "Invalid NUL in SQL".to_string())?;
        let mut err_ptr: *mut c_char = ptr::null_mut();
        let rc = unsafe {
            (self.api.exec)(
                self.raw,
                c_sql.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                &mut err_ptr,
            )
        };
        if rc != SQLITE_OK {
            let msg = if !err_ptr.is_null() {
                let s = unsafe { CStr::from_ptr(err_ptr).to_string_lossy().into_owned() };
                unsafe { (self.api.free)(err_ptr.cast()) };
                s
            } else {
                unsafe { read_errmsg(self.api, self.raw) }
            };
            return Err(format!("SQLite exec error (rc={}): {}", rc, msg));
        }
        if !err_ptr.is_null() {
            unsafe { (self.api.free)(err_ptr.cast()) };
        }
        Ok(())
    }

    pub fn prepare(&self, sql: &str) -> Result<SqliteStmt<'_>, String> {
        let mut stmt: *mut c_void = ptr::null_mut();
        let rc = unsafe {
            (self.api.prepare_v2)(
                self.raw,
                sql.as_ptr().cast::<c_char>(),
                sql.len() as c_int,
                &mut stmt,
                ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK || stmt.is_null() {
            return Err(format!(
                "SQLite prepare error (rc={}): {}",
                rc,
                unsafe { read_errmsg(self.api, self.raw) }
            ));
        }
        Ok(SqliteStmt {
            conn: self,
            raw: stmt,
        })
    }

    pub fn changes(&self) -> i32 {
        unsafe { (self.api.changes)(self.raw) }
    }

    pub fn wal_checkpoint_passive(&self) {
        if let Some(f) = self.api.wal_checkpoint_v2 {
            let mut log_frames: c_int = 0;
            let mut ckpt_frames: c_int = 0;
            unsafe {
                let _ = f(
                    self.raw,
                    ptr::null(),
                    SQLITE_CHECKPOINT_PASSIVE,
                    &mut log_frames,
                    &mut ckpt_frames,
                );
            }
        }
    }

    fn errmsg(&self) -> String {
        unsafe { read_errmsg(self.api, self.raw) }
    }
}

impl Drop for SqliteConn {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                (self.api.close_v2)(self.raw);
            }
            self.raw = ptr::null_mut();
        }
    }
}

pub struct SqliteStmt<'a> {
    conn: &'a SqliteConn,
    raw: *mut c_void,
}

impl<'a> SqliteStmt<'a> {
    pub fn reset(&mut self) -> Result<(), String> {
        let rc = unsafe { (self.conn.api.reset)(self.raw) };
        if rc != SQLITE_OK {
            return Err(format!("SQLite reset error (rc={}): {}", rc, self.conn.errmsg()));
        }
        let rc2 = unsafe { (self.conn.api.clear_bindings)(self.raw) };
        if rc2 != SQLITE_OK {
            return Err(format!(
                "SQLite clear_bindings error (rc={}): {}",
                rc2,
                self.conn.errmsg()
            ));
        }
        Ok(())
    }

    pub fn bind_text(&mut self, idx: i32, s: &str) -> Result<(), String> {
        let ptr = if s.is_empty() {
            b"\0".as_ptr().cast::<c_char>()
        } else {
            s.as_ptr().cast::<c_char>()
        };
        let rc = unsafe {
            (self.conn.api.bind_text)(self.raw, idx, ptr, s.len() as c_int, SQLITE_TRANSIENT)
        };
        if rc != SQLITE_OK {
            return Err(format!("SQLite bind_text({}) error: {}", idx, self.conn.errmsg()));
        }
        Ok(())
    }

    pub fn bind_blob(&mut self, idx: i32, bytes: &[u8]) -> Result<(), String> {
        let ptr = if bytes.is_empty() {
            b"\0".as_ptr().cast::<c_void>()
        } else {
            bytes.as_ptr().cast::<c_void>()
        };
        let rc = unsafe {
            (self.conn.api.bind_blob)(self.raw, idx, ptr, bytes.len() as c_int, SQLITE_TRANSIENT)
        };
        if rc != SQLITE_OK {
            return Err(format!("SQLite bind_blob({}) error: {}", idx, self.conn.errmsg()));
        }
        Ok(())
    }

    pub fn bind_i64(&mut self, idx: i32, val: i64) -> Result<(), String> {
        let rc = unsafe { (self.conn.api.bind_int64)(self.raw, idx, val) };
        if rc != SQLITE_OK {
            return Err(format!("SQLite bind_i64({}) error: {}", idx, self.conn.errmsg()));
        }
        Ok(())
    }

    pub fn bind_f64(&mut self, idx: i32, val: f64) -> Result<(), String> {
        let rc = unsafe { (self.conn.api.bind_double)(self.raw, idx, val) };
        if rc != SQLITE_OK {
            return Err(format!("SQLite bind_f64({}) error: {}", idx, self.conn.errmsg()));
        }
        Ok(())
    }

    pub fn bind_null(&mut self, idx: i32) -> Result<(), String> {
        let rc = unsafe { (self.conn.api.bind_null)(self.raw, idx) };
        if rc != SQLITE_OK {
            return Err(format!("SQLite bind_null({}) error: {}", idx, self.conn.errmsg()));
        }
        Ok(())
    }

    pub fn step(&mut self) -> Result<StepResult, String> {
        let rc = unsafe { (self.conn.api.step)(self.raw) };
        match rc {
            SQLITE_ROW => Ok(StepResult::Row),
            SQLITE_DONE => Ok(StepResult::Done),
            _ => Err(format!("SQLite step error (rc={}): {}", rc, self.conn.errmsg())),
        }
    }

    pub fn col_i64(&self, col: i32) -> i64 {
        unsafe { (self.conn.api.column_int64)(self.raw, col) }
    }

    pub fn col_opt_i64(&self, col: i32) -> Option<i64> {
        let ty = unsafe { (self.conn.api.column_type)(self.raw, col) };
        if ty == SQLITE_NULL {
            None
        } else {
            Some(self.col_i64(col))
        }
    }

    pub fn col_text(&self, col: i32) -> String {
        let len = unsafe { (self.conn.api.column_bytes)(self.raw, col) };
        if len <= 0 {
            return String::new();
        }
        let ptr = unsafe { (self.conn.api.column_text)(self.raw, col) };
        if ptr.is_null() {
            return String::new();
        }
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
        String::from_utf8_lossy(bytes).into_owned()
    }

    pub fn col_opt_text(&self, col: i32) -> Option<String> {
        let ty = unsafe { (self.conn.api.column_type)(self.raw, col) };
        if ty == SQLITE_NULL {
            None
        } else {
            Some(self.col_text(col))
        }
    }

    pub fn col_blob(&self, col: i32) -> Vec<u8> {
        let len = unsafe { (self.conn.api.column_bytes)(self.raw, col) };
        if len <= 0 {
            return Vec::new();
        }
        let ptr = unsafe { (self.conn.api.column_blob)(self.raw, col) };
        if ptr.is_null() {
            return Vec::new();
        }
        unsafe { std::slice::from_raw_parts(ptr, len as usize).to_vec() }
    }

    pub fn col_opt_blob(&self, col: i32) -> Option<Vec<u8>> {
        let ty = unsafe { (self.conn.api.column_type)(self.raw, col) };
        if ty == SQLITE_NULL {
            None
        } else {
            Some(self.col_blob(col))
        }
    }
}

impl Drop for SqliteStmt<'_> {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                (self.conn.api.finalize)(self.raw);
            }
            self.raw = ptr::null_mut();
        }
    }
}

unsafe fn read_errmsg(api: &SqliteApi, raw: *mut c_void) -> String {
    let ptr = (api.errmsg)(raw);
    if ptr.is_null() {
        "unknown SQLite error".to_string()
    } else {
        CStr::from_ptr(ptr).to_string_lossy().into_owned()
    }
}
