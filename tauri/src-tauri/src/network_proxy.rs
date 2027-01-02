//! Grant-scoped, multiplexed SOCKS5 CONNECT proxy over CTUN.
//!
//! CTUN frames arrive on independent QUIC streams. Exactly one reader task
//! consumes them and feeds a bounded hub; per-flow actors never call recv().
//! A single bounded writer assigns monotonically increasing sequence numbers
//! per flow. Both peers use the same flow-id router and bounded reordering.
use crate::ctun::{CtunConnection, CtunError, CtunFrame, CtunStreamKind, GrantBinding};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{Mutex, OnceLock},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{lookup_host, TcpListener, TcpStream},
    sync::{mpsc, watch},
    task::JoinSet,
    time::{timeout, Instant},
};

const MAX_CHUNK: usize = 32 * 1024;
// Vec<u8> is represented as decimal JSON bytes (up to four chars per byte).
const MAX_WIRE: usize = MAX_CHUNK * 4 + 2048;
const OPEN_TIMEOUT: Duration = Duration::from_secs(8);
// 远端上游代理单次握手上限设为 6s，确保上游代理卡死时在 REMOTE_OPEN_TIMEOUT(10s) 内仍有余量回退直连。
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(6);
// 远端建连预算（10s）必须严格小于本地等待对端应答的超时（14s），防止高 RTT 场景下本地抢先断流丢失远端拒绝/建连帧。
const REMOTE_OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const LOCAL_OPEN_TIMEOUT: Duration = Duration::from_secs(14);
const GAP_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_HOST: usize = 253;
const MAX_FLOWS: usize = 64;
const HUB_QUEUE: usize = 128;
const FLOW_QUEUE: usize = 16;
const CLOSED_FLOWS: usize = 256;

#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("proxy protocol denied")]
    Denied,
    #[error("local SOCKS client did not complete authentication or CONNECT setup")]
    LocalDenied,
    #[error("proxy protocol malformed")]
    Malformed,
    #[error("proxy connection cancelled or closed")]
    Cancelled,
    #[error("proxy byte limit exceeded")]
    ByteLimit,
    #[error("CTUN: {0}")]
    Ctun(#[from] CtunError),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Wire {
    Open {
        flow_id: String,
        seq: u64,
        host: String,
        port: u16,
    },
    Opened {
        flow_id: String,
        seq: u64,
    },
    Denied {
        flow_id: String,
        seq: u64,
        reply: u8,
    },
    Data {
        flow_id: String,
        seq: u64,
        bytes: Vec<u8>,
    },
    Close {
        flow_id: String,
        seq: u64,
    },
    HalfClose {
        flow_id: String,
        seq: u64,
    },
}
impl Wire {
    fn id(&self) -> &str {
        match self {
            Self::Open { flow_id, .. }
            | Self::Opened { flow_id, .. }
            | Self::Denied { flow_id, .. }
            | Self::Data { flow_id, .. }
            | Self::Close { flow_id, .. }
            | Self::HalfClose { flow_id, .. } => flow_id,
        }
    }
    fn seq(&self) -> u64 {
        match self {
            Self::Open { seq, .. }
            | Self::Opened { seq, .. }
            | Self::Denied { seq, .. }
            | Self::Data { seq, .. }
            | Self::Close { seq, .. }
            | Self::HalfClose { seq, .. } => *seq,
        }
    }
    fn set_seq(&mut self, value: u64) {
        match self {
            Self::Open { seq, .. }
            | Self::Opened { seq, .. }
            | Self::Denied { seq, .. }
            | Self::Data { seq, .. }
            | Self::Close { seq, .. }
            | Self::HalfClose { seq, .. } => *seq = value,
        }
    }
}

fn encode(message: &Wire) -> Result<Vec<u8>, ProxyError> {
    let bytes = serde_json::to_vec(message).map_err(|_| ProxyError::Malformed)?;
    if bytes.len() > MAX_WIRE {
        return Err(ProxyError::ByteLimit);
    }
    Ok(bytes)
}
fn decode(frame: CtunFrame) -> Result<Wire, ProxyError> {
    if !matches!(
        frame.kind,
        CtunStreamKind::NetworkProxy | CtunStreamKind::TcpForward
    ) || frame.payload.len() > MAX_WIRE
    {
        return Err(ProxyError::Malformed);
    }
    let message: Wire =
        serde_json::from_slice(&frame.payload).map_err(|_| ProxyError::Malformed)?;
    if message.id().is_empty()
        || message.id().len() > 64
        || matches!(&message, Wire::Data{bytes,..} if bytes.is_empty() || bytes.len()>MAX_CHUNK)
    {
        return Err(ProxyError::Malformed);
    }
    Ok(message)
}

/// LAN/public destination policy. DNS answers are vetted as a set and then a
/// vetted literal address is connected, preventing DNS rebinding.
fn allowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _d] = ip.octets();
            if ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_link_local()
            {
                return false;
            }
            if a == 10 || a == 172 && (16..=31).contains(&b) || a == 192 && b == 168 {
                return true;
            }
            !(a == 0
                || a == 100 && (64..=127).contains(&b)
                || a == 192 && b == 0 && (c == 0 || c == 2)
                || a == 192 && b == 88 && c == 99
                || a == 198 && (b == 18 || b == 19 || b == 51 && c == 100)
                || a == 203 && b == 0 && c == 113
                || a >= 224)
        }
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return allowed_ip(IpAddr::V4(mapped));
            }
            let s = ip.segments();
            if ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unicast_link_local()
            {
                return false;
            }
            if s[0] & 0xfe00 == 0xfc00 {
                return true;
            }
            s[0] & 0xe000 == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)
        }
    }
}
const MAX_HTTP_HEAD: usize = 16 * 1024;
const MAX_UPSTREAM_HEAD: usize = 8 * 1024;

// Track Aixnn's own local proxy listener ports so target-side upstream proxy detection
// never routes outbound proxy traffic back into Aixnn itself.
static LOCAL_PROXY_PORTS: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();

fn local_proxy_ports() -> &'static Mutex<HashSet<u16>> {
    LOCAL_PROXY_PORTS.get_or_init(|| Mutex::new(HashSet::new()))
}

struct LocalProxyPortGuard(Option<u16>);
impl LocalProxyPortGuard {
    fn register(port: Option<u16>) -> Self {
        if let Some(p) = port {
            if let Ok(mut set) = local_proxy_ports().lock() {
                set.insert(p);
            }
        }
        Self(port)
    }
}
impl Drop for LocalProxyPortGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0 {
            if let Ok(mut set) = local_proxy_ports().lock() {
                set.remove(&p);
            }
        }
    }
}

fn is_own_local_proxy(host: &str, port: u16) -> bool {
    let is_loopback_host = host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    is_loopback_host
        && local_proxy_ports()
            .lock()
            .is_ok_and(|set| set.contains(&port))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LocalProxyProtocol {
    Socks5,
    Socks4,
    HttpConnect,
    HttpForward,
}

#[derive(Debug)]
struct LocalProxyRequest {
    host: String,
    port: u16,
    protocol: LocalProxyProtocol,
    initial_payload: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum UpstreamProxyKind {
    Http,
    Socks5,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct UpstreamProxy {
    kind: UpstreamProxyKind,
    host: String,
    port: u16,
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_ip(IpAddr::V4(v4));
            }
            v6.is_loopback() || v6.is_unicast_link_local() || (v6.segments()[0] & 0xfe00 == 0xfc00)
        }
    }
}

fn validate_target_host(host: &str, port: u16) -> Result<(), ProxyError> {
    if host.is_empty()
        || host.len() > MAX_HOST
        || port == 0
        || host
            .bytes()
            .any(|b| b.is_ascii_control() || b == b'/' || b == b'\\' || b == b'@')
    {
        return Err(ProxyError::Denied);
    }
    // Enforce IP allowlist up front before consulting any upstream proxy so
    // SSRF targets (127.0.0.1, 169.254.169.254, etc.) are always rejected.
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        if !allowed_ip(ip) {
            return Err(ProxyError::Denied);
        }
    }
    Ok(())
}

async fn resolve_target(host: &str, port: u16) -> Result<Vec<SocketAddr>, ProxyError> {
    validate_target_host(host, port)?;
    let addrs: Vec<_> = timeout(OPEN_TIMEOUT, lookup_host((host, port)))
        .await
        .map_err(|_| ProxyError::Denied)?
        .map_err(|_| ProxyError::Denied)?
        .collect();
    if addrs.is_empty() || addrs.len() > 32 || addrs.iter().any(|a| !allowed_ip(a.ip())) {
        return Err(ProxyError::Denied);
    }
    Ok(addrs)
}

fn parse_host_port(authority: &str, default_port: Option<u16>) -> Result<(String, u16), ProxyError> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return Err(ProxyError::Denied);
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (addr, after) = rest.split_once(']').ok_or(ProxyError::Denied)?;
        if addr.is_empty() {
            return Err(ProxyError::Denied);
        }
        let port = if let Some(port_str) = after.strip_prefix(':') {
            port_str.parse::<u16>().map_err(|_| ProxyError::Denied)?
        } else if after.is_empty() {
            default_port.ok_or(ProxyError::Denied)?
        } else {
            return Err(ProxyError::Denied);
        };
        if port == 0 {
            return Err(ProxyError::Denied);
        }
        return Ok((addr.to_owned(), port));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return Err(ProxyError::Denied);
        }
        let port = port_str.parse::<u16>().map_err(|_| ProxyError::Denied)?;
        if port == 0 {
            return Err(ProxyError::Denied);
        }
        return Ok((host.to_owned(), port));
    }
    let port = default_port.ok_or(ProxyError::Denied)?;
    if port == 0 {
        return Err(ProxyError::Denied);
    }
    Ok((trimmed.to_owned(), port))
}

fn parse_proxy_url(raw: &str, default_kind: UpstreamProxyKind) -> Option<UpstreamProxy> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (kind, rest) = if let Some(v) = trimmed.strip_prefix("http://") {
        (UpstreamProxyKind::Http, v)
    } else if let Some(v) = trimmed.strip_prefix("https://") {
        (UpstreamProxyKind::Http, v)
    } else if let Some(v) = trimmed
        .strip_prefix("socks5://")
        .or_else(|| trimmed.strip_prefix("socks5h://"))
        .or_else(|| trimmed.strip_prefix("socks://"))
    {
        (UpstreamProxyKind::Socks5, v)
    } else {
        (default_kind, trimmed)
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    let authority = authority
        .rsplit_once('@')
        .map(|(_, right)| right)
        .unwrap_or(authority);
    let (host, port) = parse_host_port(authority, None).ok()?;
    Some(UpstreamProxy { kind, host, port })
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_proxy_server(server: &str, port: u16) -> Option<UpstreamProxy> {
    let trimmed = server.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Windows ProxyServer can be either a plain "host:port" (HTTP/HTTPS mixed) or
    // semicolon-separated entries like "http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7891".
    if !trimmed.contains('=') {
        return parse_proxy_url(trimmed, UpstreamProxyKind::Http);
    }
    let mut http_proxy = None;
    let mut https_proxy = None;
    let mut socks_proxy = None;
    for part in trimmed.split(';') {
        let Some((scheme, addr)) = part.trim().split_once('=') else {
            continue;
        };
        let scheme = scheme.trim().to_ascii_lowercase();
        let addr = addr.trim();
        match scheme.as_str() {
            "https" => https_proxy = parse_proxy_url(addr, UpstreamProxyKind::Http),
            "http" => http_proxy = parse_proxy_url(addr, UpstreamProxyKind::Http),
            "socks" | "socks5" => socks_proxy = parse_proxy_url(addr, UpstreamProxyKind::Socks5),
            _ => {}
        }
    }
    if port == 80 {
        http_proxy.or(https_proxy).or(socks_proxy)
    } else {
        https_proxy.or(http_proxy).or(socks_proxy)
    }
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<u8> = pattern.bytes().collect();
    let t: Vec<u8> = text.bytes().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut match_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            match_ti = ti;
        } else if let Some(s) = star {
            pi = s + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn should_bypass_upstream(host: &str, overrides: &[String]) -> bool {
    let lower = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || !lower.contains('.')
    {
        return true;
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        if is_private_ip(ip) {
            return true;
        }
    }
    for raw in overrides {
        let rule = raw.trim().to_ascii_lowercase();
        if rule.is_empty() {
            continue;
        }
        if rule == "*" || rule == "<local>" && !lower.contains('.') {
            return true;
        }
        if let Some(suffix) = rule.strip_prefix('.') {
            if lower == suffix || lower.ends_with(&format!(".{suffix}")) {
                return true;
            }
        } else if rule.contains('*') {
            if wildcard_match(&rule, &lower) {
                return true;
            }
        } else if lower == rule || lower.ends_with(&format!(".{rule}")) {
            return true;
        }
    }
    false
}

#[cfg(target_os = "windows")]
fn read_windows_system_proxy(port: u16) -> Option<(UpstreamProxy, Vec<String>)> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY_CURRENT_USER, KEY_QUERY_VALUE,
        REG_DWORD, REG_SZ,
    };
    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(Some(0)).collect()
    }
    fn query_value(key: isize, name: &str) -> Option<(u32, Vec<u8>)> {
        let name_w = wide(name);
        let mut kind = 0u32;
        let mut size = 0u32;
        let status = unsafe {
            RegQueryValueExW(
                key,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                &mut kind,
                std::ptr::null_mut(),
                &mut size,
            )
        };
        if status != 0 || size == 0 || size > 65536 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let status = unsafe {
            RegQueryValueExW(
                key,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                &mut kind,
                buf.as_mut_ptr(),
                &mut size,
            )
        };
        if status != 0 {
            return None;
        }
        buf.truncate(size as usize);
        Some((kind, buf))
    }
    fn query_string(key: isize, name: &str) -> Option<String> {
        let (kind, bytes) = query_value(key, name)?;
        if kind != REG_SZ || (bytes.len() & 1) != 0 {
            return None;
        }
        let words: Vec<u16> = bytes
            .chunks(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .take_while(|n| *n != 0)
            .collect();
        String::from_utf16(&words).ok()
    }
    let mut key = 0;
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            wide("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings").as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut key,
        )
    };
    if status != 0 {
        return None;
    }
    let enabled = query_value(key, "ProxyEnable")
        .and_then(|(kind, bytes)| {
            (kind == REG_DWORD && bytes.len() == 4)
                .then(|| u32::from_le_bytes(bytes.try_into().unwrap()) != 0)
        })
        .unwrap_or(false);
    let server = if enabled {
        query_string(key, "ProxyServer")
    } else {
        None
    };
    let overrides = query_string(key, "ProxyOverride")
        .map(|raw| {
            raw.split([';', ','])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    unsafe { RegCloseKey(key) };
    let proxy = server.and_then(|s| parse_windows_proxy_server(&s, port))?;
    Some((proxy, overrides))
}

fn read_env_upstream_proxy(port: u16) -> Option<(UpstreamProxy, Vec<String>)> {
    let keys: &[&str] = if port == 80 {
        &[
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
            "all_proxy",
            "HTTPS_PROXY",
            "https_proxy",
        ]
    } else {
        &[
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
            "HTTP_PROXY",
            "http_proxy",
        ]
    };
    let proxy = keys
        .iter()
        .find_map(|key| std::env::var(key).ok())
        .and_then(|val| parse_proxy_url(&val, UpstreamProxyKind::Http))?;
    let overrides = std::env::var("NO_PROXY")
        .or_else(|_| std::env::var("no_proxy"))
        .map(|raw| {
            raw.split([',', ';'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    Some((proxy, overrides))
}

fn detect_upstream_proxy(host: &str, port: u16) -> Option<UpstreamProxy> {
    #[cfg(target_os = "windows")]
    let found = read_windows_system_proxy(port).or_else(|| read_env_upstream_proxy(port));
    #[cfg(not(target_os = "windows"))]
    let found = read_env_upstream_proxy(port);
    let (proxy, overrides) = found?;
    if is_own_local_proxy(&proxy.host, proxy.port) || should_bypass_upstream(host, &overrides) {
        return None;
    }
    Some(proxy)
}

#[cfg(any(target_os = "macos", test))]
fn mac_https_proxy(settings: &str) -> Option<(UpstreamProxy, Vec<String>)> {
    let field = |name: &str| {
        settings.lines().find_map(|line| {
            let (key, value) = line.trim().split_once(" : ")?;
            (key == name).then_some(value.trim())
        })
    };
    if field("HTTPSEnable")? != "1" {
        return None;
    }
    let proxy = UpstreamProxy {
        kind: UpstreamProxyKind::Http,
        host: field("HTTPSProxy")?.to_owned(),
        port: field("HTTPSPort")?.parse().ok()?,
    };
    let exceptions = settings.lines()
        .skip_while(|line| !line.trim().starts_with("ExceptionsList :"))
        .skip(1)
        .take_while(|line| line.trim() != "}")
        .filter_map(|line| line.split_once(" : ").map(|(_, v)| v.trim().to_owned()))
        .collect();
    Some((proxy, exceptions))
}

// Only tunnel the public signaling service through an already configured
// loopback proxy. TLS and application authentication stay with the caller.
pub(crate) async fn local_signaling_tunnel() -> Option<TcpStream> {
    const HOST: &str = "aixnn.com";
    let proxy = tokio::task::spawn_blocking(|| {
        #[cfg(target_os = "macos")]
        {
            let output = std::process::Command::new("/usr/sbin/scutil")
                .arg("--proxy").output().ok()?;
            if !output.status.success() {
                return None;
            }
            let (proxy, exceptions) = mac_https_proxy(std::str::from_utf8(&output.stdout).ok()?)?;
            if should_bypass_upstream(HOST, &exceptions) || is_own_local_proxy(&proxy.host, proxy.port) {
                return None;
            }
            Some(proxy)
        }
        #[cfg(not(target_os = "macos"))]
        detect_upstream_proxy(HOST, 443)
    }).await.ok()??;
    if !proxy.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()) || proxy.port == 0 {
        return None;
    }
    connect_via_upstream(&proxy, HOST, 443).await.ok()
}

#[test]
fn mac_signaling_proxy_respects_https_switch_and_exceptions() {
    let config = "ExceptionsList : <array> {\n 0 : *.local\n 1 : aixnn.com\n}\nHTTPSEnable : 1\nHTTPSProxy : 127.0.0.1\nHTTPSPort : 7890";
    let (proxy, exceptions) = mac_https_proxy(config).unwrap();
    assert_eq!(proxy.port, 7890);
    assert!(should_bypass_upstream("aixnn.com", &exceptions));
    assert!(mac_https_proxy(&config.replace("Enable : 1", "Enable : 0")).is_none());
}

async fn connect_via_http_proxy(
    proxy: &UpstreamProxy,
    host: &str,
    port: u16,
) -> Result<TcpStream, ProxyError> {
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port)).await?;
    let target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while head.len() < MAX_UPSTREAM_HEAD {
        if stream.read_exact(&mut byte).await.is_err() {
            return Err(ProxyError::Denied);
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    if !head.ends_with(b"\r\n\r\n") {
        return Err(ProxyError::Denied);
    }
    let text = std::str::from_utf8(&head).map_err(|_| ProxyError::Denied)?;
    let status_line = text.lines().next().unwrap_or("");
    let ok = status_line.starts_with("HTTP/1.1 200") || status_line.starts_with("HTTP/1.0 200");
    if !ok {
        return Err(ProxyError::Denied);
    }
    Ok(stream)
}

async fn connect_via_socks5_proxy(
    proxy: &UpstreamProxy,
    host: &str,
    port: u16,
) -> Result<TcpStream, ProxyError> {
    if host.len() > 255 {
        return Err(ProxyError::Denied);
    }
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port)).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting != [5, 0] {
        return Err(ProxyError::Denied);
    }
    let mut req = Vec::with_capacity(7 + host.len());
    req.extend_from_slice(&[5, 1, 0, 3, host.len() as u8]);
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await?;
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await?;
    if reply[0] != 5 || reply[1] != 0 {
        return Err(ProxyError::Denied);
    }
    let skip = match reply[3] {
        1 => 6,
        4 => 18,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            len[0] as usize + 2
        }
        _ => return Err(ProxyError::Denied),
    };
    let mut discard = vec![0u8; skip];
    stream.read_exact(&mut discard).await?;
    Ok(stream)
}

async fn connect_via_upstream(
    proxy: &UpstreamProxy,
    host: &str,
    port: u16,
) -> Result<TcpStream, ProxyError> {
    match proxy.kind {
        UpstreamProxyKind::Http => connect_via_http_proxy(proxy, host, port).await,
        UpstreamProxyKind::Socks5 => connect_via_socks5_proxy(proxy, host, port).await,
    }
}

enum HubEvent {
    Frame(Wire),
    Accepted {
        client: TcpStream,
        peer: SocketAddr,
        label: String,
        cancel: watch::Receiver<bool>,
    },
    ListenerStopped(String),
    ReaderClosed,
    Done(String),
    Fatal,
}
type Outbound = mpsc::Sender<Wire>;
async fn wait_cancelled(mut cancelled: watch::Receiver<bool>) {
    loop {
        if *cancelled.borrow_and_update() {
            return;
        }
        match cancelled.changed().await {
            Ok(()) => continue,
            Err(_) => std::future::pending::<()>().await,
        }
    }
}
struct Route {
    tx: mpsc::Sender<Wire>,
    expected: u64,
    pending: BTreeMap<u64, Wire>,
    gap_since: Option<Instant>,
}

fn reader(
    connection: CtunConnection,
    binding: GrantBinding,
    kind: CtunStreamKind,
    events: mpsc::Sender<HubEvent>,
) {
    tokio::spawn(async move {
        loop {
            // recv is intentionally never selected/cancelled: accept_bi/read_to_end
            // is not cancellation-safe. Closing the QUIC connection stops it.
            let result = connection.recv_bound(&binding).await;
            let Ok(frame) = result else {
                break;
            };
            if frame.kind != kind {
                connection.close();
                break;
            }
            let Ok(message) = decode(frame) else {
                connection.close();
                break;
            };
            if events.send(HubEvent::Frame(message)).await.is_err() {
                break;
            }
        }
        let _ = events.send(HubEvent::ReaderClosed).await;
    });
}
fn writer(
    connection: CtunConnection,
    binding: GrantBinding,
    kind: CtunStreamKind,
    mut rx: mpsc::Receiver<Wire>,
) {
    tokio::spawn(async move {
        let mut seqs: HashMap<String, u64> = HashMap::new();
        while let Some(mut message) = rx.recv().await {
            let id = message.id().to_owned();
            let terminal = matches!(message, Wire::Close { .. } | Wire::Denied { .. });
            let seq = seqs.entry(id.clone()).or_default();
            let current = *seq;
            let Some(next) = seq.checked_add(1) else {
                connection.close();
                return;
            };
            *seq = next;
            message.set_seq(current);
            let Ok(payload) = encode(&message) else {
                connection.close();
                return;
            };
            if connection
                .send(CtunFrame {
                    kind,
                    binding: binding.clone(),
                    payload,
                })
                .await
                .is_err()
            {
                connection.close();
                return;
            }
            if terminal {
                seqs.remove(&id);
            }
        }
    });
}

fn flow_id() -> Result<String, ProxyError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| ProxyError::Malformed)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

async fn read_socks5_after_version(
    client: &mut TcpStream,
    password: &str,
    allow_no_auth: bool,
) -> Result<LocalProxyRequest, ProxyError> {
    let mut count = [0u8; 1];
    client.read_exact(&mut count).await?;
    if count[0] == 0 || count[0] > 16 {
        return Err(ProxyError::Denied);
    }
    let mut methods = vec![0; count[0] as usize];
    client.read_exact(&mut methods).await?;
    let method = if allow_no_auth && methods.contains(&0) {
        0
    } else if methods.contains(&2) {
        2
    } else {
        client.write_all(&[5, 0xff]).await?;
        return Err(ProxyError::Denied);
    };
    client.write_all(&[5, method]).await?;
    if method == 2 {
        let mut auth = [0; 2];
        client.read_exact(&mut auth).await?;
        if auth[0] != 1 || auth[1] == 0 {
            return Err(ProxyError::Denied);
        }
        let mut user = vec![0; auth[1] as usize];
        client.read_exact(&mut user).await?;
        let mut plen = [0];
        client.read_exact(&mut plen).await?;
        if plen[0] == 0 {
            return Err(ProxyError::Denied);
        }
        let mut pass = vec![0; plen[0] as usize];
        client.read_exact(&mut pass).await?;
        if user.as_slice() != b"aixnn" || pass.as_slice() != password.as_bytes() {
            client.write_all(&[1, 1]).await?;
            return Err(ProxyError::Denied);
        }
        client.write_all(&[1, 0]).await?;
    }
    let mut req = [0; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 5 || req[2] != 0 {
        let _ = socks_reply(client, 1).await;
        return Err(ProxyError::Denied);
    }
    if req[1] != 1 {
        let _ = socks_reply(client, 7).await;
        return Err(ProxyError::Denied);
    }
    let host = match req[3] {
        1 => {
            let mut b = [0; 4];
            client.read_exact(&mut b).await?;
            IpAddr::from(b).to_string()
        }
        4 => {
            let mut b = [0; 16];
            client.read_exact(&mut b).await?;
            IpAddr::from(b).to_string()
        }
        3 => {
            let mut l = [0];
            client.read_exact(&mut l).await?;
            if l[0] == 0 {
                let _ = socks_reply(client, 8).await;
                return Err(ProxyError::Denied);
            }
            let mut b = vec![0; l[0] as usize];
            client.read_exact(&mut b).await?;
            String::from_utf8(b).map_err(|_| ProxyError::Denied)?
        }
        _ => {
            let _ = socks_reply(client, 8).await;
            return Err(ProxyError::Denied);
        }
    };
    let mut p = [0; 2];
    client.read_exact(&mut p).await?;
    Ok(LocalProxyRequest {
        host,
        port: u16::from_be_bytes(p),
        protocol: LocalProxyProtocol::Socks5,
        initial_payload: Vec::new(),
    })
}

async fn read_nul_string(client: &mut TcpStream, limit: usize) -> Result<String, ProxyError> {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    loop {
        if buf.len() >= limit {
            return Err(ProxyError::Denied);
        }
        client.read_exact(&mut b).await?;
        if b[0] == 0 {
            return String::from_utf8(buf).map_err(|_| ProxyError::Denied);
        }
        buf.push(b[0]);
    }
}

async fn read_socks4_after_version(client: &mut TcpStream) -> Result<LocalProxyRequest, ProxyError> {
    let mut header = [0u8; 7];
    client.read_exact(&mut header).await?;
    if header[0] != 1 {
        let _ = client.write_all(&[0, 0x5b, 0, 0, 0, 0, 0, 0]).await;
        return Err(ProxyError::Denied);
    }
    let port = u16::from_be_bytes([header[1], header[2]]);
    let ip = [header[3], header[4], header[5], header[6]];
    let _userid = read_nul_string(client, 256).await?;
    // SOCKS4a encodes 0.0.0.x (x != 0) followed by a NUL-terminated domain name so DNS
    // resolution happens at the remote exit rather than on the local host.
    let host = if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] != 0 {
        read_nul_string(client, MAX_HOST + 1).await?
    } else {
        std::net::Ipv4Addr::from(ip).to_string()
    };
    Ok(LocalProxyRequest {
        host,
        port,
        protocol: LocalProxyProtocol::Socks4,
        initial_payload: Vec::new(),
    })
}

fn parse_http_proxy_head(buf: &[u8], body_start: usize) -> Result<LocalProxyRequest, ProxyError> {
    let head = std::str::from_utf8(&buf[..body_start]).map_err(|_| ProxyError::Denied)?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or(ProxyError::Denied)?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or(ProxyError::Denied)?;
    let target = parts.next().ok_or(ProxyError::Denied)?;
    let version = parts.next().ok_or(ProxyError::Denied)?;
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return Err(ProxyError::Denied);
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_host_port(target, Some(443))?;
        return Ok(LocalProxyRequest {
            host,
            port,
            protocol: LocalProxyProtocol::HttpConnect,
            initial_payload: Vec::new(),
        });
    }
    if !matches!(
        method,
        "GET" | "POST" | "PUT" | "DELETE" | "HEAD" | "OPTIONS" | "PATCH"
    ) {
        return Err(ProxyError::Denied);
    }
    // Plain HTTP proxy requests carry an absolute URI like `http://example.com:8080/path`
    // or `http://example.com?query=1` (case-insensitive scheme).
    let rest = target
        .get(..7)
        .filter(|prefix| prefix.eq_ignore_ascii_case("http://"))
        .map(|_| &target[7..])
        .ok_or(ProxyError::Denied)?;
    // 兼容无显式 `/` 直接跟 `?` 的绝对 URI（如 `http://example.com?a=1`），避免把查询串误并入主机名。
    let (authority, path_cow): (&str, std::borrow::Cow<'_, str>) = match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'?' => (
            &rest[..idx],
            std::borrow::Cow::Owned(format!("/{}", &rest[idx..])),
        ),
        Some(idx) => (&rest[..idx], std::borrow::Cow::Borrowed(&rest[idx..])),
        None => (rest, std::borrow::Cow::Borrowed("/")),
    };
    let path = path_cow.as_ref();
    let (host, port) = parse_host_port(authority, Some(80))?;
    let mut rewritten = format!("{method} {path} {version}\r\n");
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:") || lower.starts_with("proxy-authorization:") {
            continue;
        }
        rewritten.push_str(line);
        rewritten.push_str("\r\n");
    }
    rewritten.push_str("\r\n");
    let mut initial_payload = rewritten.into_bytes();
    initial_payload.extend_from_slice(&buf[body_start..]);
    Ok(LocalProxyRequest {
        host,
        port,
        protocol: LocalProxyProtocol::HttpForward,
        initial_payload,
    })
}

async fn read_http_after_first_byte(
    client: &mut TcpStream,
    first: u8,
) -> Result<LocalProxyRequest, ProxyError> {
    let mut buf = Vec::with_capacity(1024);
    buf.push(first);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return parse_http_proxy_head(&buf, pos + 4);
        }
        if buf.len() >= MAX_HTTP_HEAD {
            return Err(ProxyError::Denied);
        }
        let n = client.read(&mut chunk).await?;
        if n == 0 {
            return Err(ProxyError::Denied);
        }
        let take = n.min(MAX_HTTP_HEAD - buf.len());
        buf.extend_from_slice(&chunk[..take]);
    }
}

/// Accepts SOCKS5 (with password auth on LAN or no-auth on loopback), plus SOCKS4/4a and
/// HTTP/HTTPS CONNECT on loopback so OS system proxy settings work seamlessly for all clients.
async fn read_local_proxy_request(
    client: &mut TcpStream,
    password: &str,
    allow_no_auth: bool,
) -> Result<LocalProxyRequest, ProxyError> {
    let mut first = [0u8; 1];
    client.read_exact(&mut first).await?;
    match first[0] {
        5 => read_socks5_after_version(client, password, allow_no_auth).await,
        4 if allow_no_auth => read_socks4_after_version(client).await,
        b if allow_no_auth && b.is_ascii_alphabetic() => {
            read_http_after_first_byte(client, b).await
        }
        _ => Err(ProxyError::Denied),
    }
}

async fn socks_reply(client: &mut TcpStream, code: u8) -> Result<(), ProxyError> {
    client.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    Ok(())
}
/// 在本地等待对端 `Wire::Opened`/`Wire::Denied` 超时时，向客户端回写明确的协议级网关超时/不可达响应，
/// 避免直接切断 TCP 导致浏览器或 curl 仅看到空 EOF（`curl: (97)`）。
async fn send_open_timeout_reply(client: &mut TcpStream, protocol: LocalProxyProtocol) {
    match protocol {
        LocalProxyProtocol::Socks5 => {
            let _ = socks_reply(client, 4).await;
        }
        LocalProxyProtocol::Socks4 => {
            let _ = client.write_all(&[0, 0x5b, 0, 0, 0, 0, 0, 0]).await;
        }
        LocalProxyProtocol::HttpConnect | LocalProxyProtocol::HttpForward => {
            let _ = client
                .write_all(
                    b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    }
}
// A full TCP send buffer must not stop us draining the opposite direction.
// In particular, an echo server can itself be waiting for its output to drain.
async fn pump_flow(
    socket: &mut TcpStream,
    id: &str,
    rx: &mut mpsc::Receiver<Wire>,
    out: &Outbound,
) -> Result<(), ProxyError> {
    let (mut read, mut write) = socket.split();
    let upload = async {
        let mut buf = vec![0; MAX_CHUNK];
        loop {
            let n = read.read(&mut buf).await?;
            let frame = if n == 0 {
                Wire::HalfClose {
                    flow_id: id.to_owned(),
                    seq: 0,
                }
            } else {
                Wire::Data {
                    flow_id: id.to_owned(),
                    seq: 0,
                    bytes: buf[..n].to_vec(),
                }
            };
            out.send(frame).await.map_err(|_| ProxyError::Cancelled)?;
            if n == 0 {
                return Ok::<(), ProxyError>(());
            }
        }
    };
    let download = async {
        loop {
            match rx.recv().await {
                Some(Wire::Data { bytes, .. }) => {
                    timeout(OPEN_TIMEOUT, write.write_all(&bytes))
                        .await
                        .map_err(|_| ProxyError::Cancelled)??;
                }
                Some(Wire::HalfClose { .. }) => {
                    write.shutdown().await?;
                    return Ok(true);
                }
                Some(Wire::Close { .. }) | None => {
                    write.shutdown().await?;
                    return Ok(false);
                }
                _ => return Err(ProxyError::Malformed),
            }
        }
    };
    tokio::pin!(upload, download);
    tokio::select! {
        result = &mut upload => {
            result?;
            download.await?;
        }
        half_closed = &mut download => {
            if half_closed? {
                upload.await?;
            }
        }
    }
    Ok(())
}

// Each argument is a distinct actor resource or protocol field.
#[allow(clippy::too_many_arguments)]
async fn local_flow(
    mut client: TcpStream,
    peer: SocketAddr,
    password: String,
    fixed_label: Option<String>,
    id: String,
    mut rx: mpsc::Receiver<Wire>,
    out: Outbound,
    done: mpsc::Sender<HubEvent>,
    cancelled: watch::Receiver<bool>,
) {
    let allow_no_auth = peer.ip().is_loopback();
    let mut open_sent = false;
    let result: Result<(), ProxyError> = async {
        let request = if let Some(label) = &fixed_label {
            LocalProxyRequest {
                host: label.clone(),
                port: 0,
                protocol: LocalProxyProtocol::Socks5,
                initial_payload: Vec::new(),
            }
        } else {
            timeout(
                OPEN_TIMEOUT,
                read_local_proxy_request(&mut client, &password, allow_no_auth),
            )
            .await
            .map_err(|_| ProxyError::LocalDenied)??
        };
        let LocalProxyRequest {
            host,
            port,
            protocol,
            initial_payload,
        } = request;
        out.send(Wire::Open {
            flow_id: id.clone(),
            seq: 0,
            host,
            port,
        })
        .await
        .map_err(|_| ProxyError::Cancelled)?;
        open_sent = true;
        let open_reply = match timeout(LOCAL_OPEN_TIMEOUT, rx.recv()).await {
            Ok(Some(message)) => message,
            Ok(None) => return Err(ProxyError::Cancelled),
            Err(_) => {
                if fixed_label.is_none() {
                    crate::desktop_control::append_desktop_stream_diag(
                        "network_proxy local_flow open_timeout",
                    );
                    send_open_timeout_reply(&mut client, protocol).await;
                }
                return Err(ProxyError::Cancelled);
            }
        };
        match open_reply {
            Wire::Opened { .. } => {
                if fixed_label.is_none() {
                    match protocol {
                        LocalProxyProtocol::Socks5 => socks_reply(&mut client, 0).await?,
                        LocalProxyProtocol::Socks4 => {
                            client.write_all(&[0, 0x5a, 0, 0, 0, 0, 0, 0]).await?;
                        }
                        LocalProxyProtocol::HttpConnect => {
                            client
                                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                                .await?;
                        }
                        LocalProxyProtocol::HttpForward => {
                            for chunk in initial_payload.chunks(MAX_CHUNK) {
                                out.send(Wire::Data {
                                    flow_id: id.clone(),
                                    seq: 0,
                                    bytes: chunk.to_vec(),
                                })
                                .await
                                .map_err(|_| ProxyError::Cancelled)?;
                            }
                        }
                    }
                }
            }
            Wire::Denied { reply, .. } => {
                if fixed_label.is_none() {
                    match protocol {
                        LocalProxyProtocol::Socks5 => socks_reply(&mut client, reply).await?,
                        LocalProxyProtocol::Socks4 => {
                            client.write_all(&[0, 0x5b, 0, 0, 0, 0, 0, 0]).await?;
                        }
                        LocalProxyProtocol::HttpConnect | LocalProxyProtocol::HttpForward => {
                            client
                                .write_all(
                                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await?;
                        }
                    }
                }
                return Ok(());
            }
            _ => return Err(ProxyError::Malformed),
        }
        tokio::select! {
            _ = wait_cancelled(cancelled.clone()) => Err(ProxyError::Cancelled),
            result = pump_flow(&mut client, &id, &mut rx, &out) => result,
        }
    }.await;
    if open_sent && matches!(result, Err(ProxyError::Malformed)) {
        let _ = done.send(HubEvent::Fatal).await;
    }
    if open_sent {
        let _ = out
            .send(Wire::Close {
                flow_id: id.clone(),
                seq: 0,
            })
            .await;
    }
    let _ = done.send(HubEvent::Done(id)).await;
}

async fn connect_remote_target(
    host: &str,
    port: u16,
    configured: Option<std::net::SocketAddr>,
    upstream: Option<&UpstreamProxy>,
) -> Result<Option<TcpStream>, ProxyError> {
    connect_remote_target_with_upstream_timeout(
        host,
        port,
        configured,
        upstream,
        UPSTREAM_CONNECT_TIMEOUT,
    )
    .await
}

async fn connect_remote_target_with_upstream_timeout(
    host: &str,
    port: u16,
    configured: Option<std::net::SocketAddr>,
    upstream: Option<&UpstreamProxy>,
    upstream_timeout: Duration,
) -> Result<Option<TcpStream>, ProxyError> {
    if let Some(address) = configured {
        return Ok(TcpStream::connect(address).await.ok());
    }
    validate_target_host(host, port)?;
    if let Some(proxy) = upstream {
        // Route external domains through the exit host's configured upstream proxy so
        // remote DNS resolution avoids local DNS poisoning / mismatched TLS certificates.
        // 用独立短超时约束上游代理握手，防止死掉的系统代理耗尽整个远程建连窗口。
        if let Ok(Ok(stream)) =
            timeout(upstream_timeout, connect_via_upstream(proxy, host, port)).await
        {
            return Ok(Some(stream));
        }
    }
    let addrs = resolve_target(host, port).await?;
    for addr in addrs {
        if let Ok(stream) = TcpStream::connect(addr).await {
            return Ok(Some(stream));
        }
    }
    Ok(None)
}

async fn remote_flow(
    id: String,
    host: String,
    port: u16,
    configured: Option<std::net::SocketAddr>,
    mut rx: mpsc::Receiver<Wire>,
    out: Outbound,
    done: mpsc::Sender<HubEvent>,
) {
    let mut opened = false;
    let result: Result<(), ProxyError> = async {
        let upstream = if configured.is_none() {
            detect_upstream_proxy(&host, port)
        } else {
            None
        };
        let attempt = timeout(
            REMOTE_OPEN_TIMEOUT,
            connect_remote_target(&host, port, configured, upstream.as_ref()),
        )
        .await;
        let mut target = match attempt {
            Ok(Ok(Some(target))) => target,
            Ok(Ok(None)) => { out.send(Wire::Denied{flow_id:id.clone(),seq:0,reply:5}).await.map_err(|_|ProxyError::Cancelled)?; return Ok(()); }
            _ => { out.send(Wire::Denied{flow_id:id.clone(),seq:0,reply:2}).await.map_err(|_|ProxyError::Cancelled)?; return Ok(()); }
        };
        out.send(Wire::Opened{flow_id:id.clone(),seq:0}).await.map_err(|_|ProxyError::Cancelled)?; opened=true;
        pump_flow(&mut target, &id, &mut rx, &out).await
    }.await;
    if opened && matches!(result, Err(ProxyError::Malformed)) {
        let _ = done.send(HubEvent::Fatal).await;
    }
    if opened {
        let _ = out
            .send(Wire::Close {
                flow_id: id.clone(),
                seq: 0,
            })
            .await;
    }
    let _ = done.send(HubEvent::Done(id)).await;
}

type DestinationMap = std::sync::Arc<
    std::sync::RwLock<HashMap<String, crate::port_forward::ForwardDestination>>,
>;

/// Session-scoped policy for `device.connect` `TcpForward` flows so AI Share gateway access
/// (`__aixnn_ai_gateway__`) stays strictly isolated from general port-forwarding permissions.
#[derive(Clone)]
pub struct ConfiguredForwardPolicy {
    pub destinations: DestinationMap,
    pub allow_forward: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub allow_ai: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub ai_gateway: std::sync::Arc<std::sync::Mutex<Option<SocketAddr>>>,
}

enum InboundOpen<'a> {
    Deny,
    Allow(Option<&'a DestinationMap>),
    AllowWithPolicy(&'a ConfiguredForwardPolicy),
}

async fn route_frame(
    message: Wire,
    routes: &mut HashMap<String, Route>,
    closed: &mut VecDeque<String>,
    out: &Outbound,
    done: &mpsc::Sender<HubEvent>,
    tasks: &mut JoinSet<()>,
    open_policy: InboundOpen<'_>,
) -> Result<(), ProxyError> {
    let id = message.id().to_owned();
    if !routes.contains_key(&id) {
        if !matches!(&message, Wire::Open { .. }) && closed.iter().any(|closed_id| closed_id == &id)
        {
            return Ok(());
        }
        // A peer may finish a flow just as its local worker is removed. An
        // unknown terminal frame is harmless; unknown Open/Data is not.
        if matches!(message, Wire::Close { .. } | Wire::HalfClose { .. }) {
            return Ok(());
        }
        let Wire::Open {
            host, port, seq: 0, ..
        } = message
        else {
            return Err(ProxyError::Malformed);
        };
        let (destinations, policy) = match open_policy {
            InboundOpen::Deny => return Err(ProxyError::Denied),
            InboundOpen::Allow(destinations) => (destinations, None),
            InboundOpen::AllowWithPolicy(policy) => (None, Some(policy)),
        };
        if routes.len() >= MAX_FLOWS {
            return Err(ProxyError::ByteLimit);
        }
        let (tx, rx) = mpsc::channel(FLOW_QUEUE);
        routes.insert(
            id.clone(),
            Route {
                tx,
                expected: 1,
                pending: BTreeMap::new(),
                gap_since: None,
            },
        );
        closed.retain(|closed_id| closed_id != &id);
        let out = out.clone();
        let done = done.clone();
        let configured = match (destinations, policy) {
            (_, Some(pol)) => {
                if host == crate::ai_share::AI_GATEWAY_FORWARD_LABEL {
                    if !pol.allow_ai.load(std::sync::atomic::Ordering::Acquire) {
                        return Err(ProxyError::Denied);
                    }
                    let addr = pol
                        .ai_gateway
                        .lock()
                        .ok()
                        .and_then(|g| *g)
                        .ok_or(ProxyError::Denied)?;
                    Some(addr)
                } else {
                    if !pol.allow_forward.load(std::sync::atomic::Ordering::Acquire) {
                        return Err(ProxyError::Denied);
                    }
                    let address = pol
                        .destinations
                        .read()
                        .ok()
                        .and_then(|guard| guard.get(&host).map(|dest| dest.address))
                        .ok_or(ProxyError::Denied)?;
                    Some(address)
                }
            }
            (Some(map), None) => {
                // Read dynamically per flow so host-side enable/disable toggles take effect on live sessions.
                let address = map
                    .read()
                    .ok()
                    .and_then(|guard| guard.get(&host).map(|dest| dest.address))
                    .ok_or(ProxyError::Denied)?;
                Some(address)
            }
            (None, None) => None,
        };
        tasks.spawn(remote_flow(id, host, port, configured, rx, out, done));
        return Ok(());
    }
    let route = routes.get_mut(&id).ok_or(ProxyError::Malformed)?;
    let seq = message.seq();
    if seq < route.expected
        || route.pending.contains_key(&seq)
        || (seq > route.expected && route.pending.len() >= FLOW_QUEUE)
    {
        return Err(ProxyError::Malformed);
    }
    if seq > route.expected {
        route.gap_since.get_or_insert_with(Instant::now);
        route.pending.insert(seq, message);
        return Ok(());
    }
    route
        .tx
        .send(message)
        .await
        .map_err(|_| ProxyError::Cancelled)?;
    route.expected += 1;
    while let Some(next) = route.pending.remove(&route.expected) {
        route
            .tx
            .send(next)
            .await
            .map_err(|_| ProxyError::Cancelled)?;
        route.expected += 1;
    }
    if route.pending.is_empty() {
        route.gap_since = None
    }
    Ok(())
}

/// Endpoint side. The caller transfers ownership of the CTUN receive loop to
/// this hub after the first network.proxy Open frame has been accepted.
pub async fn serve_received(
    connection: CtunConnection,
    frame: CtunFrame,
    cancelled: watch::Receiver<bool>,
) -> Result<(), ProxyError> {
    serve_hub(connection, frame, cancelled, None, None).await
}
pub async fn serve_configured(
    connection: CtunConnection,
    frame: CtunFrame,
    cancelled: watch::Receiver<bool>,
    destinations: HashMap<String, crate::port_forward::ForwardDestination>,
) -> Result<(), ProxyError> {
    serve_hub(
        connection,
        frame,
        cancelled,
        Some(std::sync::Arc::new(std::sync::RwLock::new(destinations))),
        None,
    )
    .await
}
/// Host-side port-forward server that resolves destinations dynamically from a
/// shared `RwLock` map so toggling destinations takes effect for subsequent flows.
pub async fn serve_configured_live(
    connection: CtunConnection,
    frame: CtunFrame,
    cancelled: watch::Receiver<bool>,
    destinations: DestinationMap,
) -> Result<(), ProxyError> {
    serve_hub(connection, frame, cancelled, Some(destinations), None).await
}
/// Host-side multiplexed forward server for `device.connect`, enforcing independent
/// `allow_forward` and `allow_ai` switches so AI gateway traffic never leaks into user forwards.
pub async fn serve_configured_live_with_policy(
    connection: CtunConnection,
    frame: CtunFrame,
    cancelled: watch::Receiver<bool>,
    policy: ConfiguredForwardPolicy,
) -> Result<(), ProxyError> {
    serve_hub(connection, frame, cancelled, None, Some(policy)).await
}
async fn serve_hub(
    connection: CtunConnection,
    frame: CtunFrame,
    cancelled: watch::Receiver<bool>,
    destinations: Option<DestinationMap>,
    policy: Option<ConfiguredForwardPolicy>,
) -> Result<(), ProxyError> {
    let kind = frame.kind;
    let binding = frame.binding.clone();
    let first = decode(frame)?;
    if !matches!(first, Wire::Open { seq: 0, .. }) {
        return Err(ProxyError::Malformed);
    }
    let (events_tx, mut events_rx) = mpsc::channel(HUB_QUEUE);
    reader(connection.clone(), binding.clone(), kind, events_tx.clone());
    let (out_tx, out_rx) = mpsc::channel(HUB_QUEUE);
    writer(connection.clone(), binding, kind, out_rx);
    let mut routes = HashMap::new();
    let mut closed = VecDeque::new();
    let mut remote_tasks = JoinSet::new();
    let open_policy = match policy.as_ref() {
        Some(pol) => InboundOpen::AllowWithPolicy(pol),
        None => InboundOpen::Allow(destinations.as_ref()),
    };
    route_frame(
        first,
        &mut routes,
        &mut closed,
        &out_tx,
        &events_tx,
        &mut remote_tasks,
        open_policy,
    )
    .await?;
    let mut gap_tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = wait_cancelled(cancelled.clone()) => {
                if kind == CtunStreamKind::NetworkProxy {
                    crate::desktop_control::append_desktop_stream_diag("network_proxy serve_hub exit reason=cancelled");
                }
                connection.close();
                remote_tasks.abort_all();
                return Ok(());
            }
            _ = connection.closed() => {
                if kind == CtunStreamKind::NetworkProxy {
                    crate::desktop_control::append_desktop_stream_diag("network_proxy serve_hub exit reason=connection_closed");
                }
                remote_tasks.abort_all();
                return Ok(());
            }
            _ = gap_tick.tick() => {
                if routes.values().any(|route| route.gap_since.is_some_and(|t| t.elapsed() > GAP_TIMEOUT)) {
                    if kind == CtunStreamKind::NetworkProxy {
                        crate::desktop_control::append_desktop_stream_diag("network_proxy serve_hub exit reason=gap_timeout");
                    }
                    connection.close();
                    remote_tasks.abort_all();
                    return Err(ProxyError::Malformed);
                }
            }
            _ = remote_tasks.join_next(), if !remote_tasks.is_empty() => {}
            event = events_rx.recv() => match event {
                Some(HubEvent::Frame(message)) => {
                    let open_policy = match policy.as_ref() {
                        Some(pol) => InboundOpen::AllowWithPolicy(pol),
                        None => InboundOpen::Allow(destinations.as_ref()),
                    };
                    if let Err(error) = route_frame(message, &mut routes, &mut closed, &out_tx, &events_tx, &mut remote_tasks, open_policy).await {
                        if kind == CtunStreamKind::NetworkProxy {
                            crate::desktop_control::append_desktop_stream_diag("network_proxy serve_hub exit reason=route_error");
                        }
                        connection.close();
                        remote_tasks.abort_all();
                        return Err(error);
                    }
                }
                Some(HubEvent::Accepted { .. } | HubEvent::ListenerStopped(_)) => {}
                Some(HubEvent::Done(id)) => {
                    routes.remove(&id);
                    closed.push_back(id);
                    while closed.len() > CLOSED_FLOWS { closed.pop_front(); }
                }
                Some(HubEvent::Fatal) => {
                    if kind == CtunStreamKind::NetworkProxy {
                        crate::desktop_control::append_desktop_stream_diag("network_proxy serve_hub exit reason=fatal");
                    }
                    connection.close();
                    remote_tasks.abort_all();
                    return Err(ProxyError::Cancelled);
                }
                Some(HubEvent::ReaderClosed) | None => {
                    if kind == CtunStreamKind::NetworkProxy {
                        crate::desktop_control::append_desktop_stream_diag("network_proxy serve_hub exit reason=reader_closed");
                    }
                    remote_tasks.abort_all();
                    return Err(ProxyError::Cancelled);
                }
            },
        }
    }
}

type StopCallback = Box<dyn FnOnce() + Send>;

struct ListenerRegistration {
    forward_id: String,
    listener: TcpListener,
    label: String,
    cancel: watch::Receiver<bool>,
    active: std::sync::Arc<std::sync::atomic::AtomicBool>,
    on_stop: StopCallback,
}

/// Multiplexes multiple independent local TCP forward listeners over a single
/// durable CTUN connection so individual port mappings can start and stop
/// without tearing down sibling forwards.
#[derive(Clone)]
pub struct ForwardHubHandle {
    register_tx: mpsc::Sender<ListenerRegistration>,
    closed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl ForwardHubHandle {
    pub fn is_closed(&self) -> bool {
        self.closed.load(std::sync::atomic::Ordering::Acquire) || self.register_tx.is_closed()
    }

    pub async fn add_listener(
        &self,
        forward_id: String,
        listener: TcpListener,
        label: String,
        cancel: watch::Receiver<bool>,
        active: std::sync::Arc<std::sync::atomic::AtomicBool>,
        on_stop: StopCallback,
    ) -> Result<(), ProxyError> {
        if self.is_closed() {
            return Err(ProxyError::Cancelled);
        }
        self.register_tx
            .send(ListenerRegistration {
                forward_id,
                listener,
                label,
                cancel,
                active,
                on_stop,
            })
            .await
            .map_err(|_| ProxyError::Cancelled)
    }
}

/// Spawns a multiplexed client-side `TcpForward` hub owning the sole CTUN
/// reader/writer pair on `connection`. Individual listeners can be added and
/// cancelled independently without closing `connection`.
pub fn spawn_forward_hub(
    connection: CtunConnection,
    binding: GrantBinding,
    on_shutdown: impl FnOnce() + Send + 'static,
) -> ForwardHubHandle {
    let (register_tx, mut register_rx) = mpsc::channel::<ListenerRegistration>(64);
    let closed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let closed_flag = closed.clone();
    tokio::spawn(async move {
        let (events_tx, mut events_rx) = mpsc::channel(HUB_QUEUE);
        reader(
            connection.clone(),
            binding.clone(),
            CtunStreamKind::TcpForward,
            events_tx.clone(),
        );
        let (out_tx, out_rx) = mpsc::channel(HUB_QUEUE);
        writer(
            connection.clone(),
            binding,
            CtunStreamKind::TcpForward,
            out_rx,
        );
        let mut routes: HashMap<String, Route> = HashMap::new();
        let mut closed_flows = VecDeque::new();
        let mut clients = JoinSet::new();
        let mut listeners = JoinSet::new();
        let mut listener_callbacks: HashMap<
            String,
            (std::sync::Arc<std::sync::atomic::AtomicBool>, StopCallback),
        > = HashMap::new();
        let mut remote_tasks = JoinSet::new();
        let mut gap_tick = tokio::time::interval(Duration::from_secs(1));
        let mut register_open = true;

        loop {
            tokio::select! {
                _ = connection.closed() => break,
                reg = register_rx.recv(), if register_open => match reg {
                    Some(reg) => {
                        if *reg.cancel.borrow() {
                            reg.active.store(false, std::sync::atomic::Ordering::Release);
                            (reg.on_stop)();
                            drop(reg.listener);
                            continue;
                        }
                        let fwd_id = reg.forward_id.clone();
                        listener_callbacks.insert(fwd_id.clone(), (reg.active, reg.on_stop));
                        let listener = reg.listener;
                        let label = reg.label;
                        let cancel = reg.cancel;
                        let events = events_tx.clone();
                        listeners.spawn(async move {
                            loop {
                                tokio::select! {
                                    _ = wait_cancelled(cancel.clone()) => break,
                                    accepted = listener.accept() => {
                                        let Ok((client, peer)) = accepted else { break; };
                                        if events.send(HubEvent::Accepted {
                                            client,
                                            peer,
                                            label: label.clone(),
                                            cancel: cancel.clone(),
                                        }).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            // Drop listener immediately on cancel so local_port is released promptly.
                            drop(listener);
                            let _ = events.send(HubEvent::ListenerStopped(fwd_id)).await;
                        });
                    }
                    None => {
                        register_open = false;
                        if listener_callbacks.is_empty() {
                            break;
                        }
                    }
                },
                event = events_rx.recv() => match event {
                    Some(HubEvent::Accepted { client, peer, label, cancel, .. }) => {
                        if routes.len() >= MAX_FLOWS {
                            drop(client);
                            continue;
                        }
                        let Ok(id) = flow_id() else {
                            drop(client);
                            continue;
                        };
                        let (tx, rx) = mpsc::channel(FLOW_QUEUE);
                        routes.insert(id.clone(), Route { tx, expected: 0, pending: BTreeMap::new(), gap_since: None });
                        clients.spawn(local_flow(
                            client,
                            peer,
                            String::new(),
                            Some(label),
                            id,
                            rx,
                            out_tx.clone(),
                            events_tx.clone(),
                            cancel,
                        ));
                    }
                    Some(HubEvent::ListenerStopped(fwd_id)) => {
                        if let Some((active, on_stop)) = listener_callbacks.remove(&fwd_id) {
                            active.store(false, std::sync::atomic::Ordering::Release);
                            on_stop();
                        }
                        if !register_open && listener_callbacks.is_empty() {
                            break;
                        }
                    }
                    Some(HubEvent::Frame(message)) => {
                        if route_frame(message, &mut routes, &mut closed_flows, &out_tx, &events_tx, &mut remote_tasks, InboundOpen::Deny).await.is_err() {
                            connection.close();
                            break;
                        }
                    }
                    Some(HubEvent::Done(id)) => {
                        routes.remove(&id);
                        closed_flows.push_back(id);
                        while closed_flows.len() > CLOSED_FLOWS { closed_flows.pop_front(); }
                    }
                    Some(HubEvent::Fatal) | Some(HubEvent::ReaderClosed) | None => break,
                },
                _ = gap_tick.tick() => {
                    if routes.values().any(|route| route.gap_since.is_some_and(|t| t.elapsed() > GAP_TIMEOUT)) {
                        connection.close();
                        break;
                    }
                }
                _ = listeners.join_next(), if !listeners.is_empty() => {}
                _ = clients.join_next(), if !clients.is_empty() => {}
                _ = remote_tasks.join_next(), if !remote_tasks.is_empty() => {}
            }
        }

        closed_flag.store(true, std::sync::atomic::Ordering::Release);
        listeners.abort_all();
        clients.abort_all();
        remote_tasks.abort_all();
        for (_, (active, on_stop)) in listener_callbacks.drain() {
            active.store(false, std::sync::atomic::Ordering::Release);
            on_stop();
        }
        on_shutdown();
    });

    ForwardHubHandle {
        register_tx,
        closed,
    }
}

/// Local SOCKS listener. All QUIC reads belong to a single non-cancelled
/// reader task; each accepted socket gets its own bounded flow actor.
pub async fn run_listener(
    connection: CtunConnection,
    binding: GrantBinding,
    listener: TcpListener,
    password: String,
    cancelled: watch::Receiver<bool>,
) -> Result<(), ProxyError> {
    run_hub(connection, binding, listener, password, cancelled, None).await
}
pub async fn run_forward_listener(
    connection: CtunConnection,
    binding: GrantBinding,
    listener: TcpListener,
    label: String,
    cancelled: watch::Receiver<bool>,
) -> Result<(), ProxyError> {
    run_hub(
        connection,
        binding,
        listener,
        String::new(),
        cancelled,
        Some(label),
    )
    .await
}
async fn run_hub(
    connection: CtunConnection,
    binding: GrantBinding,
    listener: TcpListener,
    password: String,
    mut cancelled: watch::Receiver<bool>,
    fixed_label: Option<String>,
) -> Result<(), ProxyError> {
    let kind = if fixed_label.is_some() {
        CtunStreamKind::TcpForward
    } else {
        CtunStreamKind::NetworkProxy
    };
    let _local_port_guard = if fixed_label.is_none() {
        LocalProxyPortGuard::register(listener.local_addr().ok().map(|addr| addr.port()))
    } else {
        LocalProxyPortGuard::register(None)
    };
    let (events_tx, mut events_rx) = mpsc::channel(HUB_QUEUE);
    reader(connection.clone(), binding.clone(), kind, events_tx.clone());
    let (out_tx, out_rx) = mpsc::channel(HUB_QUEUE);
    writer(connection.clone(), binding, kind, out_rx);
    let mut routes: HashMap<String, Route> = HashMap::new();
    let mut closed = VecDeque::new();
    let mut clients = JoinSet::new();
    let mut remote_tasks = JoinSet::new();
    let mut gap_tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = cancelled.changed() => {
                if kind == CtunStreamKind::NetworkProxy {
                    crate::desktop_control::append_desktop_stream_diag("network_proxy client_hub exit reason=cancelled");
                }
                connection.close();
                clients.abort_all();
                remote_tasks.abort_all();
                return Ok(());
            }
            _ = connection.closed() => {
                if kind == CtunStreamKind::NetworkProxy {
                    crate::desktop_control::append_desktop_stream_diag("network_proxy client_hub exit reason=connection_closed");
                }
                clients.abort_all();
                remote_tasks.abort_all();
                return Err(ProxyError::Cancelled);
            }
            accepted = listener.accept() => {
                let (client, peer) = accepted?;
                if routes.len() >= MAX_FLOWS { drop(client); continue; }
                let id = flow_id()?;
                let (tx, rx) = mpsc::channel(FLOW_QUEUE);
                routes.insert(id.clone(), Route { tx, expected: 0, pending: BTreeMap::new(), gap_since: None });
                clients.spawn(local_flow(client, peer, password.clone(), fixed_label.clone(), id, rx, out_tx.clone(), events_tx.clone(), cancelled.clone()));
            }
            event = events_rx.recv() => match event {
                Some(HubEvent::Frame(message)) => {
                    if let Err(error) = route_frame(message, &mut routes, &mut closed, &out_tx, &events_tx, &mut remote_tasks, InboundOpen::Deny).await {
                        if kind == CtunStreamKind::NetworkProxy {
                            crate::desktop_control::append_desktop_stream_diag("network_proxy client_hub exit reason=route_error");
                        }
                        connection.close(); clients.abort_all(); remote_tasks.abort_all(); return Err(error);
                    }
                }
                Some(HubEvent::Accepted { .. } | HubEvent::ListenerStopped(_)) => {}
                Some(HubEvent::Done(id)) => {
                    routes.remove(&id);
                    closed.push_back(id);
                    while closed.len() > CLOSED_FLOWS { closed.pop_front(); }
                }
                Some(HubEvent::Fatal) => {
                    if kind == CtunStreamKind::NetworkProxy {
                        crate::desktop_control::append_desktop_stream_diag("network_proxy client_hub exit reason=fatal");
                    }
                    connection.close(); clients.abort_all(); remote_tasks.abort_all(); return Err(ProxyError::Cancelled);
                }
                Some(HubEvent::ReaderClosed) | None => {
                    if kind == CtunStreamKind::NetworkProxy {
                        crate::desktop_control::append_desktop_stream_diag("network_proxy client_hub exit reason=reader_closed");
                    }
                    clients.abort_all(); remote_tasks.abort_all(); return Err(ProxyError::Cancelled);
                }
            },
            _ = gap_tick.tick() => {
                if routes.values().any(|route| route.gap_since.is_some_and(|t| t.elapsed() > GAP_TIMEOUT)) {
                    if kind == CtunStreamKind::NetworkProxy {
                        crate::desktop_control::append_desktop_stream_diag("network_proxy client_hub exit reason=gap_timeout");
                    }
                    connection.close(); clients.abort_all(); remote_tasks.abort_all(); return Err(ProxyError::Malformed);
                }
            }
            _ = clients.join_next(), if !clients.is_empty() => {}
            _ = remote_tasks.join_next(), if !remote_tasks.is_empty() => {}
        }
    }
}

pub fn is_allowed_ip(ip: IpAddr) -> bool {
    allowed_ip(ip)
}

#[cfg(test)]
mod mapped_forward_tests {
    use super::*;
    use crate::ctun::{connect_pinned, pinned_client, CtunEndpoint, GrantRegistry};
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use std::sync::Arc;

    #[tokio::test]
    async fn configured_forward_multiplexes_large_flows_and_stops_on_revocation() {
        timeout(Duration::from_secs(25), async {
            let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let destination = crate::port_forward::ForwardDestination::loopback(
                "echo",
                echo.local_addr().unwrap(),
            )
            .unwrap();
            let echo_task = tokio::spawn(async move {
                let mut workers = JoinSet::new();
                for _ in 0..3 {
                    let (socket, _) = echo.accept().await.unwrap();
                    workers.spawn(async move {
                        let (mut read, mut write) = socket.into_split();
                        tokio::io::copy(&mut read, &mut write).await.unwrap();
                        write.shutdown().await.unwrap();
                    });
                }
                while let Some(result) = workers.join_next().await {
                    result.unwrap();
                }
            });
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let der = cert.cert.der().clone();
            let server = CtunEndpoint::bind_pinned_identity(
                der.clone(),
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
                "127.0.0.1:0".parse().unwrap(),
            )
            .unwrap();
            let registry = Arc::new(GrantRegistry::default());
            let binding = GrantBinding {
                session_grant_id: "mapped".into(),
                access_grant_id: "approved".into(),
                nonce: "0123456789abcdef".into(),
            };
            registry.allow_scoped(binding.clone(), &[CtunStreamKind::TcpForward]);
            let address = server.local_addr().unwrap();
            let auth = registry.clone();
            let (cancel, receiver) = watch::channel(false);
            let server_task = tokio::spawn(async move {
                let connection = server.accept(auth).await.unwrap();
                let first = connection.recv().await.unwrap();
                let result = serve_configured(
                    connection,
                    first,
                    receiver,
                    HashMap::from([("echo".into(), destination)]),
                )
                .await;
                drop(server);
                result
            });
            let endpoint = pinned_client(der).unwrap();
            let connection = connect_pinned(&endpoint, address, registry.clone())
                .await
                .unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let local = listener.local_addr().unwrap();
            let local_task = tokio::spawn(run_forward_listener(
                connection.clone(),
                binding.clone(),
                listener,
                "echo".into(),
                cancel.subscribe(),
            ));
            let exchange = |value: u8| async move {
                let socket = TcpStream::connect(local).await.unwrap();
                let (mut read, mut write) = socket.into_split();
                let payload = vec![value; 2 * 1024 * 1024];
                let expected = payload.clone();
                let send = async move {
                    write.write_all(&payload).await.unwrap();
                    write.shutdown().await.unwrap();
                };
                let receive = async move {
                    let mut result = Vec::new();
                    read.read_to_end(&mut result).await.unwrap();
                    assert_eq!(result, expected);
                };
                tokio::join!(send, receive);
            };
            tokio::join!(exchange(13), exchange(27));
            exchange(42).await; // The same local listener remains available for later clients.
            echo_task.await.unwrap();
            registry.revoke(&binding);
            connection.close();
            assert!(local_task.await.unwrap().is_err());
            let _ = server_task.await.unwrap();
            endpoint.close(0_u32.into(), b"done");
        })
        .await
        .expect("persistent forwarding must complete multiple isolated flows");
    }

    #[tokio::test]
    async fn forward_hub_multiplexes_multiple_ports_and_stops_individually() {
        use std::sync::atomic::{AtomicBool, Ordering};
        timeout(Duration::from_secs(20), async {
            let echo_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let echo_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dest_a = crate::port_forward::ForwardDestination::loopback(
                "svc_a",
                echo_a.local_addr().unwrap(),
            )
            .unwrap();
            let dest_b = crate::port_forward::ForwardDestination::loopback(
                "svc_b",
                echo_b.local_addr().unwrap(),
            )
            .unwrap();
            for echo in [echo_a, echo_b] {
                tokio::spawn(async move {
                    while let Ok((socket, _)) = echo.accept().await {
                        tokio::spawn(async move {
                            let (mut r, mut w) = socket.into_split();
                            let _ = tokio::io::copy(&mut r, &mut w).await;
                        });
                    }
                });
            }
            let destinations = std::sync::Arc::new(std::sync::RwLock::new(HashMap::from([
                ("svc_a".into(), dest_a),
                ("svc_b".into(), dest_b),
            ])));
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let der = cert.cert.der().clone();
            let server = CtunEndpoint::bind_pinned_identity(
                der.clone(),
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
                "127.0.0.1:0".parse().unwrap(),
            )
            .unwrap();
            let registry = Arc::new(GrantRegistry::default());
            let binding = GrantBinding {
                session_grant_id: "hub-multi".into(),
                access_grant_id: "approved".into(),
                nonce: "0123456789abcdef".into(),
            };
            registry.allow_scoped(binding.clone(), &[CtunStreamKind::TcpForward]);
            let address = server.local_addr().unwrap();
            let auth = registry.clone();
            let (_cancel, receiver) = watch::channel(false);
            let server_dests = destinations.clone();
            tokio::spawn(async move {
                let connection = server.accept(auth).await.unwrap();
                let first = connection.recv().await.unwrap();
                let _ = serve_configured_live(connection, first, receiver, server_dests).await;
                drop(server);
            });
            let endpoint = pinned_client(der).unwrap();
            let connection = connect_pinned(&endpoint, address, registry.clone())
                .await
                .unwrap();
            let hub = spawn_forward_hub(connection.clone(), binding, || {});

            let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let p1 = l1.local_addr().unwrap();
            let (c1_tx, c1_rx) = watch::channel(false);
            let a1 = Arc::new(AtomicBool::new(true));
            let (stopped1_tx, stopped1_rx) = tokio::sync::oneshot::channel();
            hub.add_listener(
                "fwd-1".into(),
                l1,
                "svc_a".into(),
                c1_rx,
                a1.clone(),
                Box::new(move || {
                    let _ = stopped1_tx.send(());
                }),
            )
            .await
            .unwrap();

            let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let p2 = l2.local_addr().unwrap();
            let (c2_tx, c2_rx) = watch::channel(false);
            let a2 = Arc::new(AtomicBool::new(true));
            hub.add_listener(
                "fwd-2".into(),
                l2,
                "svc_b".into(),
                c2_rx,
                a2.clone(),
                Box::new(|| {}),
            )
            .await
            .unwrap();

            let roundtrip = |addr: SocketAddr, msg: &'static [u8]| async move {
                let mut stream = TcpStream::connect(addr).await.unwrap();
                stream.write_all(msg).await.unwrap();
                stream.shutdown().await.unwrap();
                let mut got = Vec::new();
                stream.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, msg);
            };
            tokio::join!(roundtrip(p1, b"alpha"), roundtrip(p2, b"beta"));

            // Stopping listener 1 must not disrupt listener 2, and listener 1 can be re-added.
            let _ = c1_tx.send(true);
            stopped1_rx.await.unwrap();
            assert!(!a1.load(Ordering::Acquire));
            assert!(a2.load(Ordering::Acquire));
            roundtrip(p2, b"still-alive").await;

            // Live destination map update removes svc_a so new connections are denied.
            destinations.write().unwrap().remove("svc_a");
            let l1_rebind = TcpListener::bind(p1).await.unwrap();
            let (_c1_re_tx, c1_re_rx) = watch::channel(false);
            let a1_re = Arc::new(AtomicBool::new(true));
            hub.add_listener(
                "fwd-1b".into(),
                l1_rebind,
                "svc_a".into(),
                c1_re_rx,
                a1_re,
                Box::new(|| {}),
            )
            .await
            .unwrap();
            let mut denied_stream = TcpStream::connect(p1).await.unwrap();
            let mut buf = Vec::new();
            let _ = denied_stream.read_to_end(&mut buf).await;
            assert!(buf.is_empty());

            let _ = c2_tx.send(true);
            connection.close();
            endpoint.close(0_u32.into(), b"done");
        })
        .await
        .expect("forward hub must multiplex and stop listeners independently");
    }
}

#[cfg(test)]
mod proxy_protocol_tests {
    use super::*;
    use crate::ctun::{connect_pinned, pinned_client, CtunEndpoint, GrantRegistry};
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use std::sync::Arc;

    #[test]
    fn windows_proxy_server_parsing_and_bypass_rules() {
        assert_eq!(
            parse_windows_proxy_server("127.0.0.1:7890", 443),
            Some(UpstreamProxy {
                kind: UpstreamProxyKind::Http,
                host: "127.0.0.1".into(),
                port: 7890,
            })
        );
        assert_eq!(
            parse_windows_proxy_server("http=127.0.0.1:7890;https=127.0.0.1:7891;socks=127.0.0.1:7892", 443),
            Some(UpstreamProxy {
                kind: UpstreamProxyKind::Http,
                host: "127.0.0.1".into(),
                port: 7891,
            })
        );
        assert_eq!(
            parse_windows_proxy_server("http=127.0.0.1:7890;https=127.0.0.1:7891;socks=127.0.0.1:7892", 80),
            Some(UpstreamProxy {
                kind: UpstreamProxyKind::Http,
                host: "127.0.0.1".into(),
                port: 7890,
            })
        );
        assert_eq!(
            parse_windows_proxy_server("socks=127.0.0.1:1080", 443),
            Some(UpstreamProxy {
                kind: UpstreamProxyKind::Socks5,
                host: "127.0.0.1".into(),
                port: 1080,
            })
        );
        let overrides = vec!["*.internal.example".into(), "192.168.*".into(), "<local>".into()];
        assert!(should_bypass_upstream("localhost", &overrides));
        assert!(should_bypass_upstream("192.168.0.10", &overrides));
        assert!(should_bypass_upstream("api.internal.example", &overrides));
        assert!(should_bypass_upstream("intranet", &overrides));
        assert!(!should_bypass_upstream("www.google.com", &overrides));
    }

    #[test]
    fn own_local_proxy_guard_prevents_self_loops_and_ssrf_blocks_loopback() {
        let _guard = LocalProxyPortGuard::register(Some(49999));
        assert!(is_own_local_proxy("127.0.0.1", 49999));
        assert!(is_own_local_proxy("localhost", 49999));
        assert!(!is_own_local_proxy("127.0.0.1", 49998));
        assert!(validate_target_host("127.0.0.1", 443).is_err());
        assert!(validate_target_host("169.254.169.254", 80).is_err());
        assert!(validate_target_host("www.google.com", 443).is_ok());
    }

    #[tokio::test]
    async fn mixed_loopback_listener_supports_http_connect_http_forward_and_socks4a() {
        timeout(Duration::from_secs(15), async {
            let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let echo_addr = echo.local_addr().unwrap();
            let echo_task = tokio::spawn(async move {
                for _ in 0..3 {
                    let (mut socket, _) = echo.accept().await.unwrap();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 256];
                        let n = socket.read(&mut buf).await.unwrap();
                        if buf[..n].starts_with(b"GET ") {
                            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                            let body = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}", req.len(), req);
                            socket.write_all(body.as_bytes()).await.unwrap();
                        } else {
                            socket.write_all(&buf[..n]).await.unwrap();
                        }
                    });
                }
            });

            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let der = cert.cert.der().clone();
            let server = CtunEndpoint::bind_pinned_identity(
                der.clone(),
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
                "127.0.0.1:0".parse().unwrap(),
            )
            .unwrap();
            let registry = Arc::new(GrantRegistry::default());
            let binding = GrantBinding {
                session_grant_id: "mixed-proxy".into(),
                access_grant_id: "approved".into(),
                nonce: "0123456789abcdef".into(),
            };
            registry.allow_scoped(binding.clone(), &[CtunStreamKind::NetworkProxy]);
            let address = server.local_addr().unwrap();
            let auth = registry.clone();
            let (_cancel_srv, srv_rx) = watch::channel(false);
            // Route through `serve_configured` with the destination mapped to `echo_addr` so
            // `remote_flow` would reject loopback unless tests verify the mixed client protocol.
            let _ = (srv_rx, auth);
            let server_task = tokio::spawn(async move {
                let connection = server.accept(registry).await.unwrap();
                let first = connection.recv().await.unwrap();
                // Inspect the first Open frame's host/port and open directly to echo_addr using
                // a custom local loop for all 3 flows via a single CTUN hub.
                let binding = first.binding.clone();
                let (events_tx, mut events_rx) = mpsc::channel(HUB_QUEUE);
                reader(connection.clone(), binding.clone(), CtunStreamKind::NetworkProxy, events_tx.clone());
                let (out_tx, out_rx) = mpsc::channel(HUB_QUEUE);
                writer(connection.clone(), binding, CtunStreamKind::NetworkProxy, out_rx);
                let mut routes = HashMap::new();
                let mut closed = VecDeque::new();
                let mut tasks = JoinSet::new();
                let handle_wire = |msg: Wire, routes: &mut HashMap<String, Route>, _closed: &mut VecDeque<String>, tasks: &mut JoinSet<()>| {
                    let id = msg.id().to_owned();
                    if let Wire::Open { host, port, seq: 0, .. } = msg {
                        assert_eq!(host, "example.test");
                        assert!(port == 443 || port == 80);
                        let (tx, rx) = mpsc::channel(FLOW_QUEUE);
                        routes.insert(id.clone(), Route { tx, expected: 1, pending: BTreeMap::new(), gap_since: None });
                        tasks.spawn(remote_flow(id, host, port, Some(echo_addr), rx, out_tx.clone(), events_tx.clone()));
                    } else if let Some(route) = routes.get_mut(&id) {
                        let _ = route.tx.try_send(msg);
                    }
                };
                handle_wire(decode(first).unwrap(), &mut routes, &mut closed, &mut tasks);
                while let Some(ev) = events_rx.recv().await {
                    match ev {
                        HubEvent::Frame(m) => handle_wire(m, &mut routes, &mut closed, &mut tasks),
                        HubEvent::Done(id) => { routes.remove(&id); }
                        HubEvent::ReaderClosed | HubEvent::Fatal => break,
                        _ => {}
                    }
                }
                drop(server);
            });

            let endpoint = pinned_client(der).unwrap();
            let connection = connect_pinned(
                &endpoint,
                address,
                {
                    let r = Arc::new(GrantRegistry::default());
                    r.allow_scoped(binding.clone(), &[CtunStreamKind::NetworkProxy]);
                    r
                },
            )
            .await
            .unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_addr = listener.local_addr().unwrap();
            let (cancel_tx, cancel_rx) = watch::channel(false);
            let local_task = tokio::spawn(run_listener(
                connection.clone(),
                binding,
                listener,
                "secret-pw".into(),
                cancel_rx,
            ));

            // 1) HTTP CONNECT
            {
                let mut s = TcpStream::connect(proxy_addr).await.unwrap();
                s.write_all(b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n").await.unwrap();
                let mut resp = [0u8; 64];
                let n = s.read(&mut resp).await.unwrap();
                assert!(std::str::from_utf8(&resp[..n]).unwrap().starts_with("HTTP/1.1 200"));
                s.write_all(b"hello-connect").await.unwrap();
                let mut out = [0u8; 32];
                let m = s.read(&mut out).await.unwrap();
                assert_eq!(&out[..m], b"hello-connect");
            }

            // 2) Plain HTTP GET forwarding
            {
                let mut s = TcpStream::connect(proxy_addr).await.unwrap();
                s.write_all(b"GET http://example.test/ping HTTP/1.1\r\nHost: example.test\r\nProxy-Connection: keep-alive\r\n\r\n").await.unwrap();
                let mut resp = vec![0u8; 256];
                let n = s.read(&mut resp).await.unwrap();
                let text = std::str::from_utf8(&resp[..n]).unwrap();
                assert!(text.contains("GET /ping HTTP/1.1"));
                assert!(!text.contains("Proxy-Connection"));
            }

            // 3) SOCKS4a CONNECT
            {
                let mut s = TcpStream::connect(proxy_addr).await.unwrap();
                let mut req = vec![4, 1, 0, 80, 0, 0, 0, 1, 0];
                req.extend_from_slice(b"example.test\0");
                s.write_all(&req).await.unwrap();
                let mut rep = [0u8; 8];
                s.read_exact(&mut rep).await.unwrap();
                assert_eq!(&rep[..2], &[0, 0x5a]);
                s.write_all(b"hello-socks4a").await.unwrap();
                let mut out = [0u8; 32];
                let m = s.read(&mut out).await.unwrap();
                assert_eq!(&out[..m], b"hello-socks4a");
            }

            let _ = cancel_tx.send(true);
            let _ = local_task.await;
            connection.close();
            let _ = server_task.await;
            echo_task.await.unwrap();
            endpoint.close(0_u32.into(), b"done");
        })
        .await
        .expect("mixed loopback proxy must handle HTTP CONNECT, HTTP GET, and SOCKS4a");
    }

    #[tokio::test]
    async fn non_loopback_peer_rejects_http_and_socks4_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_task = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n").await.unwrap();
            s
        });
        let (mut server_stream, _) = listener.accept().await.unwrap();
        let res = read_local_proxy_request(&mut server_stream, "pw", false).await;
        assert!(matches!(res, Err(ProxyError::Denied)));
        drop(client_task.await.unwrap());

        let client_task = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(&[4, 1, 0, 80, 1, 1, 1, 1, 0]).await.unwrap();
            s
        });
        let (mut server_stream, _) = listener.accept().await.unwrap();
        let res = read_local_proxy_request(&mut server_stream, "pw", false).await;
        assert!(matches!(res, Err(ProxyError::Denied)));
        drop(client_task.await.unwrap());
    }

    #[tokio::test]
    async fn connect_remote_target_tunnels_through_http_upstream_proxy() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 256];
            let n = sock.read(&mut buf).await.unwrap();
            let req = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(req.starts_with("CONNECT www.google.com:443 HTTP/1.1\r\n"));
            sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.unwrap();
            let mut data = [0u8; 16];
            let m = sock.read(&mut data).await.unwrap();
            sock.write_all(&data[..m]).await.unwrap();
        });
        let proxy = UpstreamProxy {
            kind: UpstreamProxyKind::Http,
            host: upstream_addr.ip().to_string(),
            port: upstream_addr.port(),
        };
        let mut stream = connect_remote_target("www.google.com", 443, None, Some(&proxy))
            .await
            .unwrap()
            .unwrap();
        stream.write_all(b"tls-hello").await.unwrap();
        let mut got = [0u8; 16];
        let n = stream.read(&mut got).await.unwrap();
        assert_eq!(&got[..n], b"tls-hello");
        server.await.unwrap();
    }

    #[test]
    fn timeout_hierarchy_leaves_headroom_for_upstream_fallback_and_relay_rtt() {
        assert!(UPSTREAM_CONNECT_TIMEOUT < REMOTE_OPEN_TIMEOUT);
        assert!(REMOTE_OPEN_TIMEOUT < LOCAL_OPEN_TIMEOUT);
    }

    #[test]
    fn parse_http_proxy_head_handles_mixed_case_and_query_without_slash() {
        let raw = b"GET Http://Example.COM:8080?k=v HTTP/1.1\r\nHost: Example.COM:8080\r\n\r\n";
        let req = parse_http_proxy_head(raw, raw.len()).unwrap();
        assert_eq!(req.host, "Example.COM");
        assert_eq!(req.port, 8080);
        assert_eq!(req.protocol, LocalProxyProtocol::HttpForward);
        let rewritten = std::str::from_utf8(&req.initial_payload).unwrap();
        assert!(rewritten.starts_with("GET /?k=v HTTP/1.1\r\n"));

        let raw2 = b"GET HTTP://example.org/hello?x=1 HTTP/1.1\r\nHost: example.org\r\n\r\n";
        let req2 = parse_http_proxy_head(raw2, raw2.len()).unwrap();
        assert_eq!(req2.host, "example.org");
        assert_eq!(req2.port, 80);
        assert!(std::str::from_utf8(&req2.initial_payload)
            .unwrap()
            .starts_with("GET /hello?x=1 HTTP/1.1\r\n"));
    }

    #[tokio::test]
    async fn open_timeout_writes_explicit_protocol_error_replies() {
        for (protocol, expected_prefix) in [
            (
                LocalProxyProtocol::Socks5,
                &[5u8, 4, 0, 1, 0, 0, 0, 0, 0, 0][..],
            ),
            (LocalProxyProtocol::Socks4, &[0u8, 0x5b, 0, 0, 0, 0, 0, 0][..]),
            (
                LocalProxyProtocol::HttpConnect,
                b"HTTP/1.1 504 Gateway Timeout\r\n".as_slice(),
            ),
            (
                LocalProxyProtocol::HttpForward,
                b"HTTP/1.1 504 Gateway Timeout\r\n".as_slice(),
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let client_task = tokio::spawn(async move {
                let mut sock = TcpStream::connect(addr).await.unwrap();
                let mut buf = vec![0u8; 128];
                let n = sock.read(&mut buf).await.unwrap();
                buf.truncate(n);
                buf
            });
            let (mut server_sock, _) = listener.accept().await.unwrap();
            send_open_timeout_reply(&mut server_sock, protocol).await;
            drop(server_sock);
            let reply = client_task.await.unwrap();
            assert!(
                reply.starts_with(expected_prefix),
                "unexpected reply for {:?}: {:?}",
                protocol,
                reply
            );
        }
    }

    #[tokio::test]
    async fn connect_remote_target_times_out_hanging_upstream_quickly() {
        // Bind a TCP socket that accepts and stays silent forever to simulate a wedged local proxy.
        let hanging_upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = hanging_upstream.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel::<()>();
        let accept_task = tokio::spawn(async move {
            let (_sock, _) = hanging_upstream.accept().await.unwrap();
            let _ = accepted_tx.send(());
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let proxy = UpstreamProxy {
            kind: UpstreamProxyKind::Http,
            host: addr.ip().to_string(),
            port: addr.port(),
        };
        let started = Instant::now();
        // Use a non-IP domain so validate_target_host succeeds, connect_via_upstream actually
        // dials the hanging proxy and times out after 120ms, and fallback fails DNS cleanly.
        let result = connect_remote_target_with_upstream_timeout(
            "nonexistent.invalid",
            443,
            None,
            Some(&proxy),
            Duration::from_millis(120),
        )
        .await;
        assert!(accepted_rx.await.is_ok(), "upstream proxy must have been dialed");
        assert!(matches!(result, Err(ProxyError::Denied)));
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(100) && elapsed < Duration::from_secs(3),
            "hanging upstream must time out promptly after ~120ms instead of {:?}",
            elapsed
        );
        accept_task.abort();
    }
}
