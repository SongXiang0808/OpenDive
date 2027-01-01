//! Proxy auto-detection fixing official Skydive.exe's bug:
//!   1. Respects HTTPS_PROXY / HTTP_PROXY / ALL_PROXY environment variables
//!   2. Reads Windows WinINet registry (HKCU\...\Internet Settings\ProxyEnable + ProxyServer)
//!   3. Provides direct TUN fallback so BOTH System-Proxy and TUN-mode users connect cleanly!

use crate::platform::win32;
use std::ptr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyEndpoint {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

/// Returns `true` when external Winsock hook DLLs from ProxyLane (`ProxyLaneHook64.dll` /
/// `ProxyLaneHook32.dll`) are currently injected into this process.
pub fn is_proxylane_injected() -> bool {
    unsafe {
        let h64 = win32::GetModuleHandleW(win32::wide("ProxyLaneHook64.dll").as_ptr());
        if !h64.is_null() {
            return true;
        }
        let h32 = win32::GetModuleHandleW(win32::wide("ProxyLaneHook32.dll").as_ptr());
        !h32.is_null()
    }
}

/// Parses a proxy URL (`http://127.0.0.1:7897`, `socks5h://user:pass@127.0.0.1:7897`,
/// or `127.0.0.1:7897`) into `(host, port, optional credentials)`.
pub fn parse_proxy_endpoint(raw: &str) -> Option<ProxyEndpoint> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("direct")
        || trimmed.eq_ignore_ascii_case("none")
    {
        return None;
    }
    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(trimmed);
    let authority = after_scheme.split('/').next().unwrap_or("").trim();
    if authority.is_empty() {
        return None;
    }
    let (auth_part, host_port) = match authority.rsplit_once('@') {
        Some((a, hp)) => (Some(a), hp),
        None => (None, authority),
    };
    let (host, port_str) = if let Some(rest) = host_port.strip_prefix('[') {
        let (h, p) = rest.split_once("]:")?;
        (h, p)
    } else {
        host_port.rsplit_once(':')?
    };
    let port = port_str.parse::<u16>().ok()?;
    if host.is_empty() || port == 0 {
        return None;
    }
    let (username, password) = match auth_part {
        Some(a) if !a.is_empty() => match a.split_once(':') {
            Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
            None => (Some(a.to_string()), None),
        },
        _ => (None, None),
    };
    Some(ProxyEndpoint {
        host: host.to_string(),
        port,
        username,
        password,
    })
}

/// Resolves the active proxy endpoint from explicit `proxy_override` (honoring `"direct"`/`"none"`)
/// or automatic environment / Windows system proxy detection.
pub fn resolve_proxy_endpoint(proxy_override: Option<&str>) -> Option<ProxyEndpoint> {
    if let Some(ov) = proxy_override.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_proxy_endpoint(ov);
    }
    let detected = detect_proxy()?;
    parse_proxy_endpoint(&detected.url)
}

#[derive(Clone, Debug)]
pub struct DetectedProxy {
    pub url: String,
    pub source: &'static str,
}

pub fn detect_proxy() -> Option<DetectedProxy> {
    for (key, src) in [
        ("HTTPS_PROXY", "env:HTTPS_PROXY"),
        ("https_proxy", "env:https_proxy"),
        ("ALL_PROXY", "env:ALL_PROXY"),
        ("all_proxy", "env:all_proxy"),
        ("HTTP_PROXY", "env:HTTP_PROXY"),
        ("http_proxy", "env:http_proxy"),
    ] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(DetectedProxy {
                    url: normalize_proxy_url(trimmed),
                    source: src,
                });
            }
        }
    }

    if let Some(win_proxy) = read_windows_system_proxy() {
        return Some(DetectedProxy {
            url: win_proxy,
            source: "wininet:registry",
        });
    }
    None
}

fn normalize_proxy_url(raw: &str) -> String {
    if raw.contains("://") {
        raw.to_string()
    } else {
        format!("http://{}", raw)
    }
}

fn parse_proxy_server_string(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Format can be "127.0.0.1:7890" OR "http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7891"
    if trimmed.contains('=') {
        let mut https_cand = None;
        let mut http_cand = None;
        let mut socks_cand = None;
        for part in trimmed.split(';') {
            let mut kv = part.splitn(2, '=');
            let k = kv.next()?.trim().to_ascii_lowercase();
            let v = kv.next()?.trim();
            if v.is_empty() {
                continue;
            }
            match k.as_str() {
                "https" => https_cand = Some(normalize_proxy_url(v)),
                "http" => http_cand = Some(normalize_proxy_url(v)),
                "socks" => {
                    let u = if v.contains("://") {
                        v.to_string()
                    } else {
                        format!("socks5h://{}", v)
                    };
                    socks_cand = Some(u);
                }
                _ => {}
            }
        }
        https_cand.or(http_cand).or(socks_cand)
    } else {
        Some(normalize_proxy_url(trimmed))
    }
}

fn read_windows_system_proxy() -> Option<String> {
    unsafe {
        let subkey = win32::wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        let mut hkey: win32::HKEY = ptr::null_mut();
        if win32::RegOpenKeyExW(
            win32::HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            win32::KEY_READ,
            &mut hkey,
        ) != 0
        {
            return None;
        }

        let enabled = reg_read_dword(hkey, "ProxyEnable").unwrap_or(0);
        let server = if enabled != 0 {
            reg_read_string(hkey, "ProxyServer")
        } else {
            None
        };
        win32::RegCloseKey(hkey);

        server.and_then(|s| parse_proxy_server_string(&s))
    }
}

unsafe fn reg_read_dword(hkey: win32::HKEY, name: &str) -> Option<u32> {
    let wname = win32::wide(name);
    let mut ty: win32::DWORD = 0;
    let mut val: u32 = 0;
    let mut sz: win32::DWORD = std::mem::size_of::<u32>() as win32::DWORD;
    if win32::RegQueryValueExW(
        hkey,
        wname.as_ptr(),
        ptr::null_mut(),
        &mut ty,
        (&mut val as *mut u32).cast::<u8>(),
        &mut sz,
    ) == 0
        && ty == win32::REG_DWORD
    {
        Some(val)
    } else {
        None
    }
}

unsafe fn reg_read_string(hkey: win32::HKEY, name: &str) -> Option<String> {
    let wname = win32::wide(name);
    let mut ty: win32::DWORD = 0;
    let mut sz: win32::DWORD = 0;
    if win32::RegQueryValueExW(
        hkey,
        wname.as_ptr(),
        ptr::null_mut(),
        &mut ty,
        ptr::null_mut(),
        &mut sz,
    ) != 0
        || (ty != win32::REG_SZ && ty != win32::REG_EXPAND_SZ)
        || sz == 0
    {
        return None;
    }
    let mut buf = vec![0u8; sz as usize];
    if win32::RegQueryValueExW(
        hkey,
        wname.as_ptr(),
        ptr::null_mut(),
        &mut ty,
        buf.as_mut_ptr(),
        &mut sz,
    ) != 0
    {
        return None;
    }
    let u16s: Vec<u16> = buf[..(sz as usize)]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&ch| ch != 0)
        .collect();
    Some(String::from_utf16_lossy(&u16s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_proxy_formats() {
        assert_eq!(
            parse_proxy_server_string("127.0.0.1:7890"),
            Some("http://127.0.0.1:7890".to_string())
        );
        assert_eq!(
            parse_proxy_server_string("http=127.0.0.1:8080;https=127.0.0.1:7890"),
            Some("http://127.0.0.1:7890".to_string())
        );
        assert_eq!(
            parse_proxy_server_string("socks=127.0.0.1:1080"),
            Some("socks5h://127.0.0.1:1080".to_string())
        );
    }

    #[test]
    fn test_parse_proxy_endpoint_extracts_host_port_and_auth() {
        assert_eq!(
            parse_proxy_endpoint("http://127.0.0.1:7897"),
            Some(ProxyEndpoint {
                host: "127.0.0.1".to_string(),
                port: 7897,
                username: None,
                password: None,
            })
        );
        assert_eq!(
            parse_proxy_endpoint("socks5h://alice:secret@127.0.0.1:1080/"),
            Some(ProxyEndpoint {
                host: "127.0.0.1".to_string(),
                port: 1080,
                username: Some("alice".to_string()),
                password: Some("secret".to_string()),
            })
        );
        assert_eq!(parse_proxy_endpoint("direct"), None);
        assert_eq!(parse_proxy_endpoint("none"), None);
    }
}
