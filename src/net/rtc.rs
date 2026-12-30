//! Safe Rust wrapper around the official SkydiveRTC.dll WebRTC engine.

use crate::core::logx;
use crate::platform::win32;
use libloading::{Library, Symbol};
use std::ffi::{c_char, c_void, CStr, CString};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

type Cb1 = unsafe extern "C" fn(*mut c_void, bool);
type Cb2 = unsafe extern "C" fn(*mut c_void);
type Cb3 = unsafe extern "C" fn(*mut c_void, *const u8, usize);
type Cb4 = unsafe extern "C" fn(*mut c_void);
type Cb5 = unsafe extern "C" fn(*mut c_void, bool);
type StatCb = unsafe extern "C" fn(*mut c_void, *const u8);

type FnGenCert = unsafe extern "C" fn(*mut u8, usize, *mut u8, usize) -> bool;
type FnCreateV5 = unsafe extern "C" fn(
    i32,
    *const c_char,
    Cb1,
    Cb2,
    Cb3,
    Cb4,
    Cb5,
    *mut c_void,
    *const c_char,
    *const c_char,
    *const c_char,
) -> *mut c_void;
type FnOffer = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> i32;
type FnAnswer = unsafe extern "C" fn(*mut c_void, *const c_char) -> bool;
type FnConfigureVideo = unsafe extern "C" fn(*mut c_void, i32, i32) -> bool;
type FnVideo =
    unsafe extern "C" fn(*mut c_void, *const u8, usize, *const u8, usize, i32, i32, bool);
type FnSendV2 = unsafe extern "C" fn(*mut c_void, *const u8, usize, bool) -> bool;
type FnTakeKeyframe = unsafe extern "C" fn(*mut c_void) -> bool;
type FnVideoBitrate = unsafe extern "C" fn(*mut c_void) -> u32;
type FnBufferedBytes = unsafe extern "C" fn(*mut c_void) -> u64;
type FnAudioReady = unsafe extern "C" fn(*mut c_void) -> bool;
type FnAudioV2 = unsafe extern "C" fn(*mut c_void, *const i16, usize) -> bool;
type FnStatisticsV4 = unsafe extern "C" fn(*mut c_void, StatCb, *mut c_void);
type FnDestroy = unsafe extern "C" fn(*mut c_void);

pub use opendive_rust_media_transport::compat_rtc::{RtcStats,RtcShared,RtcEvent,RustRtcConfig,TurnLease};
use opendive_rust_media_transport::compat_rtc::CompatRtcPeer;
use std::time::Instant;

unsafe extern "C" fn on_cb1(ctx: *mut c_void, flag: bool) {
    if ctx.is_null() {
        return;
    }
    let shared = &*(ctx as *const RtcShared);
    if flag {
        if !shared.dc_open.swap(true, Ordering::SeqCst) {
            logx::info("RTC", "DataChannel opened (cb1)");
        }
    } else {
        shared.gather_done.store(true, Ordering::SeqCst);
    }
}

unsafe extern "C" fn on_cb2(_ctx: *mut c_void) {
    logx::warn("RTC", "SkydiveRTC cb2 callback signaled");
}

unsafe extern "C" fn on_cb3(ctx: *mut c_void, ptr: *const u8, len: usize) {
    if ctx.is_null() {
        return;
    }
    let shared = &*(ctx as *const RtcShared);
    if ptr.is_null() || len == 0 {
        shared.closed.store(true, Ordering::SeqCst);
        shared.emit(RtcEvent::DataChannelClosed);
        return;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    let text = String::from_utf8_lossy(slice).into_owned();
    shared.emit(RtcEvent::DataMessage(text));
}

/// `SkydiveRTC.dll` invokes `cb4` on WebRTC DataChannel `OnBufferedAmountChange`
/// (fires once whenever queued SCTP messages finish draining). This is a normal
/// transport notification rather than a warning or disconnect.
unsafe extern "C" fn on_cb4(_ctx: *mut c_void) {}

unsafe extern "C" fn on_cb5(ctx: *mut c_void, connected: bool) {
    if ctx.is_null() {
        return;
    }
    let shared = &*(ctx as *const RtcShared);
    let prev = shared.pc_connected.swap(connected, Ordering::SeqCst);
    if prev != connected {
        if connected {
            logx::info("RTC", "PeerConnection connected (cb5)");
        } else {
            logx::warn("RTC", "PeerConnection disconnected (cb5)");
        }
    }
}

unsafe extern "C" fn on_stats(ctx: *mut c_void, ptr: *const u8) {
    if ctx.is_null() || ptr.is_null() {
        return;
    }
    let shared = &*(ctx as *const RtcShared);
    let b = std::slice::from_raw_parts(ptr, 0x90);
    let u64_at = |idx: usize| -> u64 {
        let off = idx * 8;
        u64::from_le_bytes(b[off..off + 8].try_into().unwrap_or([0; 8]))
    };
    let f64_at = |idx: usize| -> f64 {
        let off = idx * 8;
        f64::from_le_bytes(b[off..off + 8].try_into().unwrap_or([0; 8]))
    };
    if let Ok(mut out) = shared.stats.lock() {
        out.bytes_sent = u64_at(1);
        out.frames_sent = u64_at(5);
        out.rtt_ms = f64_at(3);
        out.packets_sent = u64_at(10);
    }
}

pub fn discover_skydive_rtc_dir() -> Result<PathBuf, String> {
    // 1. Explicit env var
    if let Ok(d) = std::env::var("SKYDIVE_RTC_DIR") {
        let p = PathBuf::from(d);
        if p.join("SkydiveRTC.dll").exists() {
            return Ok(p);
        }
    }
    // 2. Sibling next to exe
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if dir.join("SkydiveRTC.dll").exists() {
                return Ok(dir.to_path_buf());
            }
        }
    }
    // 3. Official WindowsApps OpenAI.Codex_* via Appx package query (works even when directory listing is denied)
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(out) = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "(Get-AppxPackage OpenAI.Codex | Sort-Object Version -Descending | Select-Object -First 1).InstallLocation",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let loc = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !loc.is_empty() {
                let cand = Path::new(&loc).join("app").join("resources").join("skydive");
                if cand.join("SkydiveRTC.dll").exists() {
                    return Ok(cand);
                }
            }
        }
    }
    // 4. Fallback directory enumeration in WindowsApps
    let pattern = win32::wide(r"C:\Program Files\WindowsApps\OpenAI.Codex_*");
    let mut best: Option<PathBuf> = None;
    unsafe {
        let mut data: win32::WIN32_FIND_DATAW = std::mem::zeroed();
        let h = win32::FindFirstFileW(pattern.as_ptr(), &mut data);
        if h != win32::INVALID_HANDLE_VALUE {
            loop {
                let len = data
                    .cFileName
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(data.cFileName.len());
                let name = String::from_utf16_lossy(&data.cFileName[..len]);
                let cand = Path::new(r"C:\Program Files\WindowsApps")
                    .join(&name)
                    .join("app")
                    .join("resources")
                    .join("skydive");
                if cand.join("SkydiveRTC.dll").exists()
                    && best.as_ref().map(|b| cand > *b).unwrap_or(true)
                {
                    best = Some(cand);
                }
                if win32::FindNextFileW(h, &mut data) == 0 {
                    break;
                }
            }
            win32::FindClose(h);
        }
    }
    if let Some(p) = best {
        return Ok(p);
    }
    Err(
        "SkydiveRTC.dll not found. Install OpenAI Codex desktop app or set SKYDIVE_RTC_DIR."
            .to_string(),
    )
}

pub struct DllRtcPeer {
    _lib: Library,
    handle: *mut c_void,
    shared: Arc<RtcShared>,
    ctx_raw: *mut c_void,
    fn_offer: FnOffer,
    fn_answer: FnAnswer,
    fn_configure_video: FnConfigureVideo,
    fn_video: FnVideo,
    fn_send_v2: FnSendV2,
    fn_take_keyframe: FnTakeKeyframe,
    fn_video_bitrate: Option<FnVideoBitrate>,
    fn_buffered_bytes: Option<FnBufferedBytes>,
    fn_audio_ready: FnAudioReady,
    fn_audio_v2: FnAudioV2,
    fn_statistics_v4: FnStatisticsV4,
    fn_destroy: FnDestroy,
    call_lock: Mutex<()>,
}

unsafe impl Send for DllRtcPeer {}
unsafe impl Sync for DllRtcPeer {}

impl DllRtcPeer {
    pub fn new() -> Result<(Self, mpsc::UnboundedReceiver<RtcEvent>), String> {
        let dir = discover_skydive_rtc_dir()?;
        let dll_path = dir.join("SkydiveRTC.dll");
        logx::info("RTC", &format!("Loading {}", dll_path.display()));

        unsafe {
            let wdir = win32::wide(&dir.to_string_lossy());
            let _ = win32::SetDllDirectoryW(wdir.as_ptr());

            let lib = Library::new(&dll_path)
                .map_err(|e| format!("Failed loading SkydiveRTC.dll: {}", e))?;

            let fn_gen_cert: FnGenCert = *load_sym(&lib, b"skydive_rtc_generate_certificate\0")?;
            let fn_create_v5: FnCreateV5 = *load_sym(&lib, b"skydive_rtc_create_v5\0")?;
            let fn_offer: FnOffer = *load_sym(&lib, b"skydive_rtc_offer\0")?;
            let fn_answer: FnAnswer = *load_sym(&lib, b"skydive_rtc_answer\0")?;
            let fn_configure_video: FnConfigureVideo =
                *load_sym(&lib, b"skydive_rtc_configure_video\0")?;
            let fn_video: FnVideo = *load_sym(&lib, b"skydive_rtc_video\0")?;
            let fn_send_v2: FnSendV2 = *load_sym(&lib, b"skydive_rtc_send_v2\0")?;
            let fn_take_keyframe: FnTakeKeyframe =
                *load_sym(&lib, b"skydive_rtc_take_keyframe_request\0")?;
            let fn_video_bitrate: Option<FnVideoBitrate> =
                load_sym(&lib, b"skydive_rtc_video_bitrate\0").ok().map(|s| *s);
            let fn_buffered_bytes: Option<FnBufferedBytes> =
                load_sym(&lib, b"skydive_rtc_buffered_bytes\0").ok().map(|s| *s);
            let fn_audio_ready: FnAudioReady = *load_sym(&lib, b"skydive_rtc_audio_ready\0")?;
            let fn_audio_v2: FnAudioV2 = *load_sym(&lib, b"skydive_rtc_audio_v2\0")?;
            let fn_statistics_v4: FnStatisticsV4 = *load_sym(&lib, b"skydive_rtc_statistics_v4\0")?;
            let fn_destroy: FnDestroy = *load_sym(&lib, b"skydive_rtc_destroy\0")?;

            let mut cert = vec![0u8; 4096];
            let mut key = vec![0u8; 4096];
            if !fn_gen_cert(cert.as_mut_ptr(), cert.len(), key.as_mut_ptr(), key.len()) {
                return Err("skydive_rtc_generate_certificate failed".to_string());
            }
            let cert_c = CStr::from_ptr(cert.as_ptr() as *const c_char);
            let key_c = CStr::from_ptr(key.as_ptr() as *const c_char);
            let empty_c = CString::new("").unwrap();

            let (tx, rx) = mpsc::unbounded_channel();
            let shared = Arc::new(RtcShared::new(tx));
            let ctx_raw = Arc::into_raw(shared.clone()) as *mut c_void;

            let handle = fn_create_v5(
                0,
                empty_c.as_ptr(),
                on_cb1,
                on_cb2,
                on_cb3,
                on_cb4,
                on_cb5,
                ctx_raw,
                cert_c.as_ptr(),
                key_c.as_ptr(),
                ptr::null(),
            );
            if handle.is_null() {
                drop(Arc::from_raw(ctx_raw as *const RtcShared));
                return Err("skydive_rtc_create_v5 returned null".to_string());
            }

            Ok((
                Self {
                    _lib: lib,
                    handle,
                    shared,
                    ctx_raw,
                    fn_offer,
                    fn_answer,
                    fn_configure_video,
                    fn_video,
                    fn_send_v2,
                    fn_take_keyframe,
                    fn_video_bitrate,
                    fn_buffered_bytes,
                    fn_audio_ready,
                    fn_audio_v2,
                    fn_statistics_v4,
                    fn_destroy,
                    call_lock: Mutex::new(()),
                },
                rx,
            ))
        }
    }

    pub fn shared(&self) -> &Arc<RtcShared> {
        &self.shared
    }

    pub fn offer_sdp(&self) -> Result<String, String> {
        let _g = self.call_lock.lock().unwrap();
        let mut buf = vec![0u8; 65536];
        let n = unsafe { (self.fn_offer)(self.handle, buf.as_mut_ptr(), buf.len()) };
        if n <= 0 {
            return Err("skydive_rtc_offer failed to produce SDP".to_string());
        }
        let end = buf.iter().position(|&b| b == 0).unwrap_or(n as usize);
        Ok(String::from_utf8_lossy(&buf[..end]).into_owned())
    }

    pub fn set_answer_sdp(&self, sdp: &str) -> Result<(), String> {
        let _g = self.call_lock.lock().unwrap();
        let c = CString::new(sdp).map_err(|e| format!("Invalid answer SDP: {}", e))?;
        let ok = unsafe { (self.fn_answer)(self.handle, c.as_ptr()) };
        if !ok {
            return Err("skydive_rtc_answer rejected remote SDP".to_string());
        }
        Ok(())
    }

    /// Configures libwebrtc's video `RtpSender` encoding limits inside `SkydiveRTC.dll`:
    /// - `max_bitrate_bps`: `RtpEncodingParameters::max_bitrate_bps` in bits/sec (e.g. `2_000_000`)
    /// - `max_framerate`: `RtpEncodingParameters::max_framerate` in fps (e.g. `8`)
    /// Also sets `degradation_preference = MAINTAIN_RESOLUTION` inside the DLL.
    ///
    /// Verified against `SkydiveRTC.dll!skydive_rtc_configure_video` (`0x1808a0f30` -> `0x180899080`):
    /// passing `(width, height)` such as `(1280, 720)` erroneously capped WebRTC BWE and pacing to
    /// 1,280 bps (1.28 kbps) and 720 fps, causing severe frame drops and PLI storms.
    pub fn configure_video_limits(&self, max_bitrate_bps: i32, max_framerate: i32) -> bool {
        let (bps, fps) = sanitize_dll_video_limits(max_bitrate_bps, max_framerate);
        let _g = self.call_lock.lock().unwrap();
        unsafe { (self.fn_configure_video)(self.handle, bps, fps) }
    }

    pub fn push_video(&self, hdr: &[u8], body: &[u8], width: i32, height: i32, is_keyframe: bool) {
        let _g = self.call_lock.lock().unwrap();
        unsafe {
            (self.fn_video)(
                self.handle,
                hdr.as_ptr(),
                hdr.len(),
                body.as_ptr(),
                body.len(),
                width,
                height,
                is_keyframe,
            );
        }
    }

    pub fn take_keyframe_request(&self) -> bool {
        let _g = self.call_lock.lock().unwrap();
        unsafe { (self.fn_take_keyframe)(self.handle) }
    }

    /// Queries WebRTC's live congestion-control target video bitrate (bps) from `SkydiveRTC.dll`.
    /// Returns `0` when the DLL does not export the symbol or BWE has not produced an estimate yet.
    pub fn video_bitrate_bps(&self) -> u32 {
        let Some(f) = self.fn_video_bitrate else {
            return 0;
        };
        let _g = self.call_lock.lock().unwrap();
        if self.handle.is_null() {
            return 0;
        }
        unsafe { f(self.handle) }
    }

    /// Queries currently queued SCTP DataChannel bytes from `SkydiveRTC.dll`.
    pub fn dc_buffered_bytes(&self) -> u64 {
        let Some(f) = self.fn_buffered_bytes else {
            return 0;
        };
        let _g = self.call_lock.lock().unwrap();
        if self.handle.is_null() {
            return 0;
        }
        unsafe { f(self.handle) }
    }

    pub fn audio_ready(&self) -> bool {
        let _g = self.call_lock.lock().unwrap();
        unsafe { (self.fn_audio_ready)(self.handle) }
    }

    /// Push 48 kHz mono 16-bit signed PCM samples.
    /// Verified against SkydiveRTC.dll!skydive_rtc_audio_v2 (0x18089ffa0) and Skydive.exe (0x1407e4d22):
    /// arg3 is `num_samples` (int16 sample count, NOT bytes!), MUST be a multiple of 960 samples
    /// (20 ms = 1920 bytes) in range 960..=9600 (20 ms..=200 ms).
    pub fn push_audio_pcm16_48k_mono(&self, samples: &[i16]) -> bool {
        if !is_valid_audio_sample_count(samples.len()) {
            return false;
        }
        let _g = self.call_lock.lock().unwrap();
        unsafe { (self.fn_audio_v2)(self.handle, samples.as_ptr(), samples.len()) }
    }

    pub fn send_json(&self, text: &str) -> bool {
        let _g = self.call_lock.lock().unwrap();
        let b = text.as_bytes();
        unsafe { (self.fn_send_v2)(self.handle, b.as_ptr(), b.len(), false) }
    }

    pub fn send_binary(&self, data: &[u8]) -> bool {
        let _g = self.call_lock.lock().unwrap();
        unsafe { (self.fn_send_v2)(self.handle, data.as_ptr(), data.len(), true) }
    }

    /// Triggers an asynchronous WebRTC statistics snapshot (delivered on the RTC thread into `RtcShared::stats`).
    pub fn request_stats(&self) {
        let _g = self.call_lock.lock().unwrap();
        if self.handle.is_null() || self.ctx_raw.is_null() {
            return;
        }
        unsafe {
            (self.fn_statistics_v4)(self.handle, on_stats, self.ctx_raw);
        }
    }

    pub fn stats(&self) -> RtcStats {
        self.shared.stats.lock().map(|g| *g).unwrap_or_default()
    }
}

impl Drop for DllRtcPeer {
    fn drop(&mut self) {
        self.shared.close_notifications();
        let _g = self.call_lock.lock().ok();
        if !self.handle.is_null() {
            unsafe {
                (self.fn_destroy)(self.handle);
            }
            self.handle = ptr::null_mut();
        }
        if !self.ctx_raw.is_null() {
            unsafe {
                drop(Arc::from_raw(self.ctx_raw as *const RtcShared));
            }
            self.ctx_raw = ptr::null_mut();
        }
    }
}

pub enum RtcPeer { Dll(DllRtcPeer), Rust(CompatRtcPeer) }
impl RtcPeer{
    pub fn new()->Result<(Self,mpsc::UnboundedReceiver<RtcEvent>),String>{DllRtcPeer::new().map(|(p,r)|(Self::Dll(p),r))}
    pub fn new_rust(lease:TurnLease)->Result<(Self,mpsc::UnboundedReceiver<RtcEvent>),String>{
        let dll=std::env::current_exe().map_err(|_|"Cannot resolve executable directory".to_owned())?.parent().ok_or_else(||"Missing executable directory".to_owned())?.join("libopus-0-c2bd8d81f45bd5e3c5a21a9271c4ffdb.dll");
        CompatRtcPeer::new(RustRtcConfig{turn:lease,opus_dll:dll,opus_sha256:"c2bd8d81f45bd5e3c5a21a9271c4ffdb70e22ff08e2d9bc5028b98575392f871".to_owned()}).map(|(p,r)|(Self::Rust(p),r))
    }
    pub fn is_rust(&self)->bool{matches!(self,Self::Rust(_))}
    pub fn close_for_retry(&self)->bool{match self{Self::Rust(p)=>p.close_for_retry(),Self::Dll(_)=>false}}
    pub fn shared(&self)->&Arc<RtcShared>{match self{Self::Dll(p)=>p.shared(),Self::Rust(p)=>p.shared()}}
    pub fn offer_sdp(&self)->Result<String,String>{match self{Self::Dll(p)=>p.offer_sdp(),Self::Rust(p)=>p.offer_sdp()}}
    pub fn set_answer_sdp(&self,s:&str)->Result<(),String>{match self{Self::Dll(p)=>p.set_answer_sdp(s),Self::Rust(p)=>p.set_answer_sdp(s)}}
    pub fn configure_video(&self,w:i32,h:i32)->bool{match self{Self::Dll(p)=>p.configure_video_limits(2_000_000,8),Self::Rust(p)=>p.configure_video(w,h)}}
    pub fn configure_video_limits(&self,max_bitrate_bps:i32,max_framerate:i32)->bool{match self{Self::Dll(p)=>p.configure_video_limits(max_bitrate_bps,max_framerate),Self::Rust(_)=>true}}
    pub fn push_video(&self,hdr:&[u8],body:&[u8],w:i32,h:i32,key:bool){match self{Self::Dll(p)=>p.push_video(hdr,body,w,h,key),Self::Rust(p)=>{let _=p.push_video_checked(hdr,body,w,h,key,Instant::now());}}}
    pub fn push_video_checked(&self,hdr:&[u8],body:&[u8],w:i32,h:i32,key:bool,at:Instant)->bool{match self{Self::Dll(p)=>{p.push_video(hdr,body,w,h,key);true},Self::Rust(p)=>p.push_video_checked(hdr,body,w,h,key,at).is_ok()}}
    pub fn submit_native_video(&self,hdr:&[u8],body:&[u8],w:i32,h:i32,key:bool,at:Instant)->Option<opendive_rust_media_transport::compat_rtc::VideoPending>{match self{Self::Dll(_)=>None,Self::Rust(p)=>p.submit_video(hdr,body,w,h,key,at).ok()}}
    pub fn native_inspect_timing_bounds(&self)->Option<(std::time::Duration,std::time::Duration,std::time::Duration)>{match self{Self::Dll(_)=>None,Self::Rust(p)=>Some(p.inspect_timing_bounds())}}
    pub fn native_video_rate_percent(&self)->u64{match self{Self::Dll(_)=>100,Self::Rust(p)=>p.video_rate_percent()}}
    pub fn set_native_video_codec_rate(&self,bps:u64){if let Self::Rust(p)=self{p.set_video_codec_rate(bps);}}
    pub fn video_transport_stats(&self)->Option<opendive_rust_media_transport::compat_rtc::VideoTransportStats>{match self{Self::Dll(_)=>None,Self::Rust(p)=>Some(p.video_transport_stats())}}
    pub fn push_video_receipt(&self,hdr:&[u8],body:&[u8],w:i32,h:i32,key:bool,at:Instant)->Option<opendive_rust_media_transport::compat_rtc::VideoReceipt>{match self{Self::Dll(_)=>None,Self::Rust(p)=>p.push_video_checked(hdr,body,w,h,key,at).ok()}}
    pub fn take_keyframe_request(&self)->bool{match self{Self::Dll(p)=>p.take_keyframe_request(),Self::Rust(p)=>p.take_keyframe_request()}}
    pub fn video_bitrate_bps(&self)->u32{match self{Self::Dll(p)=>p.video_bitrate_bps(),Self::Rust(_)=>0}}
    pub fn dc_buffered_bytes(&self)->u64{match self{Self::Dll(p)=>p.dc_buffered_bytes(),Self::Rust(_)=>0}}
    pub fn audio_ready(&self)->bool{match self{Self::Dll(p)=>p.audio_ready(),Self::Rust(p)=>p.audio_ready()}}
    pub fn push_audio_pcm16_48k_mono(&self,s:&[i16])->bool{match self{Self::Dll(p)=>p.push_audio_pcm16_48k_mono(s),Self::Rust(p)=>p.push_audio_pcm16_48k_mono(s)}}
    pub fn send_json(&self,s:&str)->bool{match self{Self::Dll(p)=>p.send_json(s),Self::Rust(p)=>p.send_json(s)}}
    pub fn send_binary(&self,data:&[u8])->bool{match self{Self::Dll(p)=>p.send_binary(data),Self::Rust(_)=>false}}
    pub fn request_stats(&self){match self{Self::Dll(p)=>p.request_stats(),Self::Rust(p)=>p.request_stats()}}
    pub fn stats(&self)->RtcStats{match self{Self::Dll(p)=>p.stats(),Self::Rust(p)=>p.stats()}}
    pub fn control_transport_stats(&self)->Option<opendive_rust_media_transport::compat_rtc::ControlTransportStats>{match self{Self::Dll(_)=>None,Self::Rust(p)=>Some(p.control_transport_stats())}}
    pub fn audio_transport_stats(&self)->Option<opendive_rust_media_transport::compat_rtc::AudioTransportStats>{match self{Self::Dll(_)=>None,Self::Rust(p)=>Some(p.audio_transport_stats())}}
}

pub fn sanitize_dll_video_limits(max_bitrate_bps: i32, max_framerate: i32) -> (i32, i32) {
    (
        max_bitrate_bps.clamp(100_000, 10_000_000),
        max_framerate.clamp(1, 60),
    )
}

pub fn is_valid_audio_sample_count(num_samples: usize) -> bool {
    (960..=9600).contains(&num_samples) && num_samples.is_multiple_of(960)
}

unsafe fn load_sym<'a, T>(lib: &'a Library, name: &[u8]) -> Result<Symbol<'a, T>, String> {
    lib.get::<T>(name).map_err(|e| {
        format!(
            "Missing SkydiveRTC export {}: {}",
            String::from_utf8_lossy(name),
            e
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audio_v2_sample_count_abi() {
        assert!(!is_valid_audio_sample_count(0));
        assert!(!is_valid_audio_sample_count(480)); // 10ms rejected by DLL (% 960 != 0)
        assert!(is_valid_audio_sample_count(960)); // 20ms @ 48kHz mono = 960 i16 samples (1920 bytes)
        assert!(is_valid_audio_sample_count(1920)); // 40ms @ 48kHz mono = 1920 i16 samples (3840 bytes)
        assert!(is_valid_audio_sample_count(9600)); // 200ms max
        assert!(!is_valid_audio_sample_count(10560));
    }

    #[test]
    fn test_sanitize_dll_video_limits_prevents_width_height_misuse() {
        // Passing (1280, 720) by mistake must never cap WebRTC to 1.28 kbps / 720 fps.
        assert_eq!(sanitize_dll_video_limits(1280, 720), (100_000, 60));
        assert_eq!(sanitize_dll_video_limits(2_000_000, 8), (2_000_000, 8));
        assert_eq!(sanitize_dll_video_limits(0, 0), (100_000, 1));
    }

    #[test]
    #[ignore = "requires local SkydiveRTC.dll installation"]
    fn live_dll_configure_video_limits_smoke() {
        let (peer, _rx) = DllRtcPeer::new().expect("load SkydiveRTC.dll");
        assert!(
            peer.configure_video_limits(2_000_000, 8),
            "skydive_rtc_configure_video(2_000_000, 8) should return true"
        );
    }
}
