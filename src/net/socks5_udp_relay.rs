//! Built-in zero-dependency local SOCKS5 UDP ASSOCIATE relay for `SkydiveRTC.dll` (libwebrtc).
//!
//! `SkydiveRTC.dll` sends raw WebRTC UDP packets (STUN / DTLS / SRTP / SCTP) directly without
//! consulting Windows system proxy settings. When the user runs a local mixed HTTP/SOCKS5 proxy
//! such as Clash Verge (`127.0.0.1:7897`), this relay:
//!   1. Probes `SOCKS5 UDP ASSOCIATE` (RFC 1928) on the configured/detected local proxy.
//!   2. Binds one local UDP relay socket per remote IPv4 UDP ICE candidate in OpenAI's `answer.sdp`
//!      on the active local LAN IPv4 advertised in `offer.sdp`.
//!   3. Rewrites `answer.sdp`'s ICE candidates to point `SkydiveRTC.dll` at those local relay
//!      sockets while preserving exact remote source addresses (`from` == candidate addr), avoiding
//!      the `recvfrom` source-address corruption caused by external Winsock hooks like ProxyLane.
//!   4. Maintains per-client-port SOCKS5 UDP associations and tears down all sockets/threads on Drop.

use crate::core::{logx, proxy};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

const MAX_RELAYED_CANDIDATES: usize = 4;
const MAX_CLIENT_CHANNELS_PER_ENDPOINT: usize = 8;
const IO_POLL_TIMEOUT: Duration = Duration::from_millis(120);
const SOCKS5_CONNECT_TIMEOUT: Duration = Duration::from_millis(1500);
/// 4 MiB kernel UDP socket buffers prevent Windows' default 64 KiB `SO_RCVBUF`/`SO_SNDBUF`
/// from silently dropping packets during 50–120 KiB H.264 IDR keyframe + SCTP microbursts
/// (which otherwise trigger 1/sec PLI storms and starve 48 kHz Opus voice RTP).
const UDP_SOCKET_BUF_BYTES: i32 = 4 * 1024 * 1024;

#[cfg(windows)]
fn tune_udp_socket_buffers(sock: &UdpSocket, buf_bytes: i32) {
    use std::os::windows::io::AsRawSocket;
    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_SNDBUF: i32 = 0x1001;
    const SO_RCVBUF: i32 = 0x1002;
    #[link(name = "ws2_32")]
    extern "system" {
        fn setsockopt(
            s: usize,
            level: i32,
            optname: i32,
            optval: *const i8,
            optlen: i32,
        ) -> i32;
    }
    let raw = sock.as_raw_socket() as usize;
    let val = buf_bytes;
    let optlen = std::mem::size_of::<i32>() as i32;
    unsafe {
        let _ = setsockopt(raw, SOL_SOCKET, SO_RCVBUF, (&val as *const i32).cast(), optlen);
        let _ = setsockopt(raw, SOL_SOCKET, SO_SNDBUF, (&val as *const i32).cast(), optlen);
    }
}

#[cfg(not(windows))]
fn tune_udp_socket_buffers(_sock: &UdpSocket, _buf_bytes: i32) {}

#[derive(Clone, Debug)]
struct Socks5Auth {
    username: String,
    password: String,
}

#[derive(Clone, Debug)]
struct Socks5ProxyTarget {
    addr: SocketAddr,
    auth: Option<Socks5Auth>,
    display: String,
}

struct ClientChannel {
    _control_tcp: TcpStream,
    upstream_udp: UdpSocket,
    socks_udp_addr: SocketAddr,
    reader_handle: Option<JoinHandle<()>>,
}

impl Drop for ClientChannel {
    fn drop(&mut self) {
        if let Some(h) = self.reader_handle.take() {
            let _ = h.join();
        }
    }
}

pub struct Socks5UdpRelay {
    stop_flag: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    rewritten_answer_sdp: String,
    local_bind_ip: Ipv4Addr,
    mappings: Vec<(SocketAddrV4, SocketAddrV4)>,
    packets_c2s: Arc<AtomicU64>,
    packets_s2c: Arc<AtomicU64>,
}

impl Socks5UdpRelay {
    /// Attempts to start a local SOCKS5 UDP relay for `SkydiveRTC.dll` using the user's configured
    /// or Windows-detected local proxy. Returns `None` cleanly when no proxy is configured, the
    /// proxy does not support SOCKS5 UDP ASSOCIATE, or the SDPs have no relayable IPv4 UDP pairs.
    pub fn try_start(
        proxy_override: Option<&str>,
        offer_sdp: &str,
        answer_sdp: &str,
    ) -> Option<Self> {
        let ep = proxy::resolve_proxy_endpoint(proxy_override)?;
        let sock_addr = format!("{}:{}", ep.host, ep.port)
            .to_socket_addrs()
            .ok()?
            .find(|a| a.is_ipv4())
            .or_else(|| {
                format!("{}:{}", ep.host, ep.port)
                    .to_socket_addrs()
                    .ok()
                    .and_then(|mut it| it.next())
            })?;
        let target = Socks5ProxyTarget {
            addr: sock_addr,
            auth: ep.username.map(|u| Socks5Auth {
                username: u,
                password: ep.password.unwrap_or_default(),
            }),
            display: format!("{}:{}", ep.host, ep.port),
        };
        Self::try_start_with_target(target, offer_sdp, answer_sdp)
    }

    fn try_start_with_target(
        proxy_target: Socks5ProxyTarget,
        offer_sdp: &str,
        answer_sdp: &str,
    ) -> Option<Self> {
        let remote_cands = extract_answer_ipv4_udp_candidates(answer_sdp);
        if remote_cands.is_empty() {
            return None;
        }
        let local_bind_ip = pick_local_bind_ipv4(offer_sdp)?;

        // Quick probe: verify the proxy speaks SOCKS5 UDP ASSOCIATE before rewriting SDP.
        match open_socks5_udp_associate(&proxy_target) {
            Ok((probe_tcp, _probe_udp_addr)) => {
                drop(probe_tcp);
            }
            Err(e) => {
                logx::info(
                    "RTC",
                    &format!(
                        "Proxy {} does not accept SOCKS5 UDP ASSOCIATE ({}); using direct WebRTC ICE",
                        proxy_target.display, e
                    ),
                );
                return None;
            }
        }

        let stop_flag = Arc::new(AtomicBool::new(false));
        let packets_c2s = Arc::new(AtomicU64::new(0));
        let packets_s2c = Arc::new(AtomicU64::new(0));
        let mut threads = Vec::new();
        let mut mappings = Vec::new();

        for remote_addr in remote_cands.into_iter().take(MAX_RELAYED_CANDIDATES) {
            let local_sock = match UdpSocket::bind(SocketAddrV4::new(local_bind_ip, 0)) {
                Ok(s) => s,
                Err(e) => {
                    logx::warn(
                        "RTC",
                        &format!(
                            "SOCKS5 UDP relay failed binding {} for {}: {}",
                            local_bind_ip, remote_addr, e
                        ),
                    );
                    continue;
                }
            };
            let local_addr = match local_sock.local_addr() {
                Ok(SocketAddr::V4(v4)) => v4,
                _ => continue,
            };
            tune_udp_socket_buffers(&local_sock, UDP_SOCKET_BUF_BYTES);
            let _ = local_sock.set_read_timeout(Some(IO_POLL_TIMEOUT));

            let stop_c = stop_flag.clone();
            let proxy_c = proxy_target.clone();
            let c2s_cnt = packets_c2s.clone();
            let s2c_cnt = packets_s2c.clone();

            let h = thread::spawn(move || {
                run_endpoint_loop(
                    local_sock,
                    remote_addr,
                    proxy_c,
                    stop_c,
                    c2s_cnt,
                    s2c_cnt,
                );
            });
            threads.push(h);
            mappings.push((remote_addr, local_addr));
        }

        if mappings.is_empty() {
            stop_flag.store(true, Ordering::SeqCst);
            return None;
        }

        let rewritten_answer_sdp = rewrite_answer_sdp_for_relay(answer_sdp, &mappings);
        let summary: Vec<String> = mappings
            .iter()
            .map(|(rem, loc)| format!("{}->{}", loc, rem))
            .collect();
        logx::info(
            "RTC",
            &format!(
                "Built-in SOCKS5 UDP relay active via {} (local_ip={}, maps=[{}])",
                proxy_target.display,
                local_bind_ip,
                summary.join(", ")
            ),
        );

        Some(Self {
            stop_flag,
            threads,
            rewritten_answer_sdp,
            local_bind_ip,
            mappings,
            packets_c2s,
            packets_s2c,
        })
    }

    pub fn rewritten_answer_sdp(&self) -> &str {
        &self.rewritten_answer_sdp
    }

    #[allow(dead_code)]
    pub fn local_bind_ip(&self) -> Ipv4Addr {
        self.local_bind_ip
    }

    #[allow(dead_code)]
    pub fn mappings(&self) -> &[(SocketAddrV4, SocketAddrV4)] {
        &self.mappings
    }

    pub fn packet_counts(&self) -> (u64, u64) {
        (
            self.packets_c2s.load(Ordering::Relaxed),
            self.packets_s2c.load(Ordering::Relaxed),
        )
    }
}

impl Drop for Socks5UdpRelay {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        for h in self.threads.drain(..) {
            let _ = h.join();
        }
        let (c2s, s2c) = self.packet_counts();
        logx::info(
            "RTC",
            &format!(
                "Built-in SOCKS5 UDP relay stopped (c2s={} pkts, s2c={} pkts)",
                c2s, s2c
            ),
        );
    }
}

fn run_endpoint_loop(
    local_sock: UdpSocket,
    remote_addr: SocketAddrV4,
    proxy_target: Socks5ProxyTarget,
    stop_flag: Arc<AtomicBool>,
    packets_c2s: Arc<AtomicU64>,
    packets_s2c: Arc<AtomicU64>,
) {
    let mut channels: HashMap<SocketAddr, ClientChannel> = HashMap::new();
    let mut recv_buf = vec![0u8; 65536];
    let mut send_buf = Vec::with_capacity(2048);
    let ip_oct = remote_addr.ip().octets();
    let port_be = remote_addr.port().to_be_bytes();
    let socks_hdr: [u8; 10] = [
        0x00, 0x00, 0x00, 0x01, ip_oct[0], ip_oct[1], ip_oct[2], ip_oct[3], port_be[0], port_be[1],
    ];

    while !stop_flag.load(Ordering::Relaxed) {
        match local_sock.recv_from(&mut recv_buf) {
            Ok((n, client_addr)) if n > 0 => {
                if !channels.contains_key(&client_addr) {
                    if channels.len() >= MAX_CLIENT_CHANNELS_PER_ENDPOINT {
                        continue;
                    }
                    match open_client_channel(
                        &local_sock,
                        client_addr,
                        &proxy_target,
                        &stop_flag,
                        &packets_s2c,
                    ) {
                        Ok(ch) => {
                            channels.insert(client_addr, ch);
                        }
                        Err(e) => {
                            logx::warn(
                                "RTC",
                                &format!(
                                    "SOCKS5 UDP channel open failed for {} -> {}: {}",
                                    client_addr, remote_addr, e
                                ),
                            );
                            continue;
                        }
                    }
                }
                if let Some(ch) = channels.get(&client_addr) {
                    send_buf.clear();
                    send_buf.extend_from_slice(&socks_hdr);
                    send_buf.extend_from_slice(&recv_buf[..n]);
                    if ch.upstream_udp.send_to(&send_buf, ch.socks_udp_addr).is_ok() {
                        packets_c2s.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            Ok(_) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(_) => {
                if stop_flag.load(Ordering::Relaxed) {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
    }

    // Explicitly clear channels so Drop joins all s2c reader threads while stop_flag is true.
    channels.clear();
}

fn open_client_channel(
    local_sock: &UdpSocket,
    client_addr: SocketAddr,
    proxy_target: &Socks5ProxyTarget,
    stop_flag: &Arc<AtomicBool>,
    packets_s2c: &Arc<AtomicU64>,
) -> Result<ClientChannel, String> {
    let (control_tcp, socks_udp_addr) = open_socks5_udp_associate(proxy_target)?;
    let bind_addr = match socks_udp_addr.ip() {
        IpAddr::V4(v4) if v4.is_loopback() => SocketAddr::from(([127, 0, 0, 1], 0)),
        IpAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
        IpAddr::V6(v6) if v6.is_loopback() => SocketAddr::new(IpAddr::V6(v6), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0),
    };
    let upstream_udp =
        UdpSocket::bind(bind_addr).map_err(|e| format!("bind upstream UDP: {}", e))?;
    tune_udp_socket_buffers(&upstream_udp, UDP_SOCKET_BUF_BYTES);
    let _ = upstream_udp.set_read_timeout(Some(IO_POLL_TIMEOUT));

    let upstream_reader = upstream_udp
        .try_clone()
        .map_err(|e| format!("clone upstream UDP: {}", e))?;
    let local_sender = local_sock
        .try_clone()
        .map_err(|e| format!("clone local UDP: {}", e))?;
    let stop_c = stop_flag.clone();
    let s2c_cnt = packets_s2c.clone();

    let reader_handle = thread::spawn(move || {
        let mut buf = vec![0u8; 65536];
        while !stop_c.load(Ordering::Relaxed) {
            match upstream_reader.recv_from(&mut buf) {
                Ok((n, _from)) if n > 4 => {
                    if let Some(payload) = parse_socks5_udp_payload(&buf[..n]) {
                        if local_sender.send_to(payload, client_addr).is_ok() {
                            s2c_cnt.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                Ok(_) => {}
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(_) => {
                    if stop_c.load(Ordering::Relaxed) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            }
        }
    });

    Ok(ClientChannel {
        _control_tcp: control_tcp,
        upstream_udp,
        socks_udp_addr,
        reader_handle: Some(reader_handle),
    })
}

fn open_socks5_udp_associate(
    proxy_target: &Socks5ProxyTarget,
) -> Result<(TcpStream, SocketAddr), String> {
    let mut tcp = TcpStream::connect_timeout(&proxy_target.addr, SOCKS5_CONNECT_TIMEOUT)
        .map_err(|e| format!("TCP connect {}: {}", proxy_target.addr, e))?;
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(SOCKS5_CONNECT_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(SOCKS5_CONNECT_TIMEOUT));

    // 1. Greeting
    if proxy_target.auth.is_some() {
        tcp.write_all(&[0x05, 0x02, 0x00, 0x02])
            .map_err(|e| format!("write greeting: {}", e))?;
    } else {
        tcp.write_all(&[0x05, 0x01, 0x00])
            .map_err(|e| format!("write greeting: {}", e))?;
    }
    let mut method_rep = [0u8; 2];
    tcp.read_exact(&mut method_rep)
        .map_err(|e| format!("read method reply: {}", e))?;
    if method_rep[0] != 0x05 {
        return Err(format!("non-SOCKS5 reply version 0x{:02x}", method_rep[0]));
    }
    match method_rep[1] {
        0x00 => {}
        0x02 => {
            let auth = proxy_target
                .auth
                .as_ref()
                .ok_or_else(|| "proxy requires SOCKS5 username/password".to_string())?;
            let ub = auth.username.as_bytes();
            let pb = auth.password.as_bytes();
            if ub.len() > 255 || pb.len() > 255 {
                return Err("SOCKS5 credentials exceed 255 bytes".to_string());
            }
            let mut req = Vec::with_capacity(3 + ub.len() + pb.len());
            req.push(0x01);
            req.push(ub.len() as u8);
            req.extend_from_slice(ub);
            req.push(pb.len() as u8);
            req.extend_from_slice(pb);
            tcp.write_all(&req)
                .map_err(|e| format!("write RFC1929 auth: {}", e))?;
            let mut auth_rep = [0u8; 2];
            tcp.read_exact(&mut auth_rep)
                .map_err(|e| format!("read RFC1929 reply: {}", e))?;
            if auth_rep[1] != 0x00 {
                return Err(format!("SOCKS5 auth rejected (0x{:02x})", auth_rep[1]));
            }
        }
        m => return Err(format!("unsupported SOCKS5 auth method 0x{:02x}", m)),
    }

    // 2. UDP ASSOCIATE (0.0.0.0:0)
    tcp.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .map_err(|e| format!("write UDP ASSOCIATE: {}", e))?;
    let mut hdr = [0u8; 4];
    tcp.read_exact(&mut hdr)
        .map_err(|e| format!("read UDP ASSOCIATE header: {}", e))?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(format!(
            "UDP ASSOCIATE rejected (ver=0x{:02x}, rep=0x{:02x})",
            hdr[0], hdr[1]
        ));
    }
    let mut bnd_ip: IpAddr = match hdr[3] {
        0x01 => {
            let mut b = [0u8; 4];
            tcp.read_exact(&mut b)
                .map_err(|e| format!("read BND.ADDR v4: {}", e))?;
            IpAddr::V4(Ipv4Addr::from(b))
        }
        0x03 => {
            let mut l = [0u8; 1];
            tcp.read_exact(&mut l)
                .map_err(|e| format!("read BND.ADDR dom len: {}", e))?;
            let mut dom = vec![0u8; l[0] as usize];
            tcp.read_exact(&mut dom)
                .map_err(|e| format!("read BND.ADDR dom: {}", e))?;
            let s = String::from_utf8_lossy(&dom);
            s.parse::<IpAddr>().unwrap_or(proxy_target.addr.ip())
        }
        0x04 => {
            let mut b = [0u8; 16];
            tcp.read_exact(&mut b)
                .map_err(|e| format!("read BND.ADDR v6: {}", e))?;
            IpAddr::V6(std::net::Ipv6Addr::from(b))
        }
        a => return Err(format!("invalid SOCKS5 BND.ATYP 0x{:02x}", a)),
    };
    let mut pb = [0u8; 2];
    tcp.read_exact(&mut pb)
        .map_err(|e| format!("read BND.PORT: {}", e))?;
    let bnd_port = u16::from_be_bytes(pb);
    if bnd_port == 0 {
        return Err("SOCKS5 UDP ASSOCIATE returned port 0".to_string());
    }
    if bnd_ip.is_unspecified() {
        bnd_ip = proxy_target.addr.ip();
    }
    Ok((tcp, SocketAddr::new(bnd_ip, bnd_port)))
}

/// Parses an RFC 1928 SOCKS5 UDP datagram and returns the inner payload slice (`FRAG == 0`).
pub fn parse_socks5_udp_payload(datagram: &[u8]) -> Option<&[u8]> {
    if datagram.len() < 4 || datagram[0] != 0x00 || datagram[1] != 0x00 || datagram[2] != 0x00 {
        return None;
    }
    let header_len = match datagram[3] {
        0x01 => 10usize,
        0x03 => {
            if datagram.len() < 5 {
                return None;
            }
            7usize + (datagram[4] as usize)
        }
        0x04 => 22usize,
        _ => return None,
    };
    if datagram.len() <= header_len {
        return None;
    }
    Some(&datagram[header_len..])
}

/// Extracts unique IPv4 UDP ICE candidates (`ip:port`) from an SDP answer.
pub fn extract_answer_ipv4_udp_candidates(sdp: &str) -> Vec<SocketAddrV4> {
    let mut out = Vec::new();
    for line in sdp.lines() {
        let Some(rest) = line.trim().strip_prefix("a=candidate:") else {
            continue;
        };
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() < 6 || !parts[2].eq_ignore_ascii_case("udp") {
            continue;
        }
        let Ok(ip) = parts[4].parse::<Ipv4Addr>() else {
            continue;
        };
        let Ok(port) = parts[5].parse::<u16>() else {
            continue;
        };
        if ip.is_loopback() || ip.is_unspecified() || port == 0 {
            continue;
        }
        let sa = SocketAddrV4::new(ip, port);
        if !out.contains(&sa) {
            out.push(sa);
        }
    }
    out
}

/// Selects the best local IPv4 address advertised in `offer_sdp` so local relay sockets share the
/// exact active LAN interface with `SkydiveRTC.dll` (and stay off APIPA/virtual tunnels when a
/// default-route LAN IPv4 exists).
pub fn pick_local_bind_ipv4(offer_sdp: &str) -> Option<Ipv4Addr> {
    let mut offer_ips: Vec<Ipv4Addr> = Vec::new();
    for line in offer_sdp.lines() {
        let Some(rest) = line.trim().strip_prefix("a=candidate:") else {
            continue;
        };
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() < 6 || !parts[2].eq_ignore_ascii_case("udp") {
            continue;
        }
        if let Ok(ip) = parts[4].parse::<Ipv4Addr>() {
            if !ip.is_loopback() && !ip.is_unspecified() && !offer_ips.contains(&ip) {
                offer_ips.push(ip);
            }
        }
    }
    if offer_ips.is_empty() {
        return None;
    }

    // Query OS default route (no packets transmitted on UDP connect).
    if let Ok(probe) = UdpSocket::bind("0.0.0.0:0") {
        if probe.connect("1.1.1.1:80").is_ok() {
            if let Ok(SocketAddr::V4(v4)) = probe.local_addr() {
                if offer_ips.contains(v4.ip()) {
                    return Some(*v4.ip());
                }
            }
        }
    }

    // Prefer non-APIPA (169.254.x.x) and non-Wintun/FakeIP (198.18.x.x) local addresses.
    offer_ips
        .iter()
        .copied()
        .find(|ip| {
            let o = ip.octets();
            !(o[0] == 169 && o[1] == 254) && !(o[0] == 198 && (o[1] == 18 || o[1] == 19))
        })
        .or_else(|| offer_ips.first().copied())
}

/// Rewrites `answer_sdp` so every relayed remote IPv4 UDP candidate points to its corresponding
/// local relay `SocketAddrV4` and drops non-relayed remote candidates so `SkydiveRTC.dll` binds
/// cleanly to the relayed SOCKS5 UDP paths.
pub fn rewrite_answer_sdp_for_relay(
    answer_sdp: &str,
    mappings: &[(SocketAddrV4, SocketAddrV4)],
) -> String {
    let mut out_lines: Vec<String> = Vec::new();
    for raw_line in answer_sdp.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("a=candidate:") {
            let mut parts: Vec<String> = rest.split_whitespace().map(|s| s.to_string()).collect();
            if parts.len() >= 6 && parts[2].eq_ignore_ascii_case("udp") {
                if let (Ok(ip), Ok(port)) = (parts[4].parse::<Ipv4Addr>(), parts[5].parse::<u16>())
                {
                    let key = SocketAddrV4::new(ip, port);
                    if let Some((_, local)) = mappings.iter().find(|(rem, _)| *rem == key) {
                        parts[4] = local.ip().to_string();
                        parts[5] = local.port().to_string();
                        out_lines.push(format!("a=candidate:{}", parts.join(" ")));
                    }
                }
            }
            continue;
        }
        out_lines.push(line.to_string());
    }
    format!("{}\r\n", out_lines.join("\r\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[cfg(windows)]
    #[test]
    fn test_tune_udp_socket_buffers_enlarges_above_default_64kib() {
        use std::os::windows::io::AsRawSocket;
        const SOL_SOCKET: i32 = 0xFFFF;
        const SO_SNDBUF: i32 = 0x1001;
        const SO_RCVBUF: i32 = 0x1002;
        #[link(name = "ws2_32")]
        extern "system" {
            fn getsockopt(
                s: usize,
                level: i32,
                optname: i32,
                optval: *mut i8,
                optlen: *mut i32,
            ) -> i32;
        }
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind test udp");
        tune_udp_socket_buffers(&sock, UDP_SOCKET_BUF_BYTES);
        let raw = sock.as_raw_socket() as usize;
        for opt in [SO_RCVBUF, SO_SNDBUF] {
            let mut val: i32 = 0;
            let mut len: i32 = std::mem::size_of::<i32>() as i32;
            let rc = unsafe {
                getsockopt(raw, SOL_SOCKET, opt, (&mut val as *mut i32).cast(), &mut len)
            };
            assert_eq!(rc, 0);
            assert!(
                val >= 1024 * 1024,
                "expected UDP buffer >= 1 MiB after tuning, got {}",
                val
            );
        }
    }

    #[test]
    fn test_parse_socks5_udp_payload_ipv4_domain_and_frag_rejection() {
        // Valid IPv4 (10-byte header)
        let pkt = [0, 0, 0, 1, 20, 168, 48, 117, 0x0d, 0x96, 0xde, 0xad, 0xbe, 0xef];
        assert_eq!(parse_socks5_udp_payload(&pkt), Some(&[0xde, 0xad, 0xbe, 0xef][..]));

        // Valid domain ATYP=3 (len=3 "a.b" => 7 + 3 = 10-byte header)
        let dom = [0, 0, 0, 3, 3, b'a', b'.', b'b', 0x0d, 0x96, 0x42];
        assert_eq!(parse_socks5_udp_payload(&dom), Some(&[0x42][..]));

        // Non-zero FRAG rejected
        let frag = [0, 0, 1, 1, 20, 168, 48, 117, 0x0d, 0x96, 0x42];
        assert_eq!(parse_socks5_udp_payload(&frag), None);
    }

    #[test]
    fn test_rewrite_answer_sdp_replaces_relayed_udp_and_drops_unrelayed() {
        let ans = "\
v=0\r\n\
a=ice-lite\r\n\
m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n\
a=candidate:1 1 udp 2130706431 20.168.48.117 3478 typ host ufrag abc/u166\r\n\
a=candidate:2 1 udp 1828716799 2603:1030:a04::1 3478 typ host ufrag abc/u166\r\n\
a=candidate:3 1 tcp 1671430143 40.118.236.137 443 typ host tcptype passive ufrag abc/u166\r\n";
        let maps = vec![(
            SocketAddrV4::new(Ipv4Addr::new(20, 168, 48, 117), 3478),
            SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 50), 54321),
        )];
        let rewritten = rewrite_answer_sdp_for_relay(ans, &maps);
        assert!(rewritten.contains(
            "a=candidate:1 1 udp 2130706431 192.168.1.50 54321 typ host ufrag abc/u166"
        ));
        assert!(!rewritten.contains("20.168.48.117"));
        assert!(!rewritten.contains("2603:1030"));
        assert!(!rewritten.contains("40.118.236.137"));
    }

    #[test]
    fn test_socks5_udp_relay_end_to_end_roundtrip_with_mock_server() {
        // Spin up a real local mock SOCKS5 UDP ASSOCIATE server + echo UDP endpoint on 127.0.0.1.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock socks5 tcp");
        let proxy_addr = listener.local_addr().unwrap();
        let socks_udp = UdpSocket::bind("127.0.0.1:0").expect("bind mock socks5 udp");
        let socks_udp_port = socks_udp.local_addr().unwrap().port();
        let _ = listener.set_nonblocking(true);
        let _ = socks_udp.set_read_timeout(Some(Duration::from_millis(100)));

        let srv_stop = Arc::new(AtomicBool::new(false));
        let stop_tcp = srv_stop.clone();
        let tcp_thread = thread::spawn(move || {
            let mut conns = Vec::new();
            while !stop_tcp.load(Ordering::Relaxed) {
                if let Ok((mut s, _)) = listener.accept() {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut g = [0u8; 3];
                    if s.read_exact(&mut g).is_ok() && g[0] == 5 {
                        let _ = s.write_all(&[5, 0]);
                        let mut req = [0u8; 10];
                        if s.read_exact(&mut req).is_ok() && req[1] == 3 {
                            let pb = socks_udp_port.to_be_bytes();
                            let _ = s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, pb[0], pb[1]]);
                            conns.push(s);
                        }
                    }
                } else {
                    thread::sleep(Duration::from_millis(10));
                }
            }
            drop(conns);
        });

        let stop_udp = srv_stop.clone();
        let udp_thread = thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !stop_udp.load(Ordering::Relaxed) {
                if let Ok((n, from)) = socks_udp.recv_from(&mut buf) {
                    if n > 10 && buf[3] == 1 {
                        // Echo back with SOCKS5 UDP header + inverted first payload byte
                        let mut rep = buf[..n].to_vec();
                        rep[10] ^= 0xFF;
                        let _ = socks_udp.send_to(&rep, from);
                    }
                }
            }
        });

        // Pick a real bindable local IPv4 (127.0.0.1 for loopback test via custom offer helper)
        let probe_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client_addr_ip = match probe_sock.local_addr().unwrap() {
            SocketAddr::V4(v4) => *v4.ip(),
            _ => Ipv4Addr::LOCALHOST,
        };
        drop(probe_sock);

        let remote_addr = SocketAddrV4::new(Ipv4Addr::new(20, 168, 48, 117), 3478);
        let ans_sdp = "\
v=0\r\n\
a=candidate:1 1 udp 2130706431 20.168.48.117 3478 typ host ufrag test/u1\r\n";

        // Start relay bound on 127.0.0.1 (using internal constructor to test loopback cleanly)
        let local_sock = UdpSocket::bind(SocketAddrV4::new(client_addr_ip, 0)).unwrap();
        let local_relay_addr = match local_sock.local_addr().unwrap() {
            SocketAddr::V4(v4) => v4,
            _ => unreachable!(),
        };
        let _ = local_sock.set_read_timeout(Some(IO_POLL_TIMEOUT));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let c2s = Arc::new(AtomicU64::new(0));
        let s2c = Arc::new(AtomicU64::new(0));
        let target = Socks5ProxyTarget {
            addr: proxy_addr,
            auth: None,
            display: proxy_addr.to_string(),
        };
        let h = thread::spawn({
            let stop_c = stop_flag.clone();
            let c2s_c = c2s.clone();
            let s2c_c = s2c.clone();
            move || run_endpoint_loop(local_sock, remote_addr, target, stop_c, c2s_c, s2c_c)
        });
        let relay = Socks5UdpRelay {
            stop_flag,
            threads: vec![h],
            rewritten_answer_sdp: rewrite_answer_sdp_for_relay(
                ans_sdp,
                &[(remote_addr, local_relay_addr)],
            ),
            local_bind_ip: client_addr_ip,
            mappings: vec![(remote_addr, local_relay_addr)],
            packets_c2s: c2s,
            packets_s2c: s2c,
        };

        assert!(relay
            .rewritten_answer_sdp()
            .contains(&format!("127.0.0.1 {}", local_relay_addr.port())));

        // Verify two separate client ports both get their own replies with exact `from == local_relay_addr`!
        for tag in [0x11u8, 0x22u8] {
            let cli = UdpSocket::bind("127.0.0.1:0").unwrap();
            let _ = cli.set_read_timeout(Some(Duration::from_secs(2)));
            cli.send_to(&[tag, 0xAA, 0xBB], local_relay_addr).unwrap();
            let mut rbuf = [0u8; 64];
            let (rn, rfrom) = cli.recv_from(&mut rbuf).expect("receive echoed udp");
            assert_eq!(rfrom, SocketAddr::V4(local_relay_addr));
            assert_eq!(&rbuf[..rn], &[tag ^ 0xFF, 0xAA, 0xBB]);
        }
        assert_eq!(relay.packet_counts(), (2, 2));

        drop(relay);
        srv_stop.store(true, Ordering::SeqCst);
        let _ = tcp_thread.join();
        let _ = udp_thread.join();
    }
}
