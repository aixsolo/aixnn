//! WebSocket client connection helper with HTTP CONNECT proxy support and stable User-Agent.
//!
//! `reqwest` honors `http_proxy` / `https_proxy` / `no_proxy` automatically, whereas
//! `tokio_tungstenite::connect_async` opens direct TCP connections and fails inside
//! proxy-gated VMs (such as Muse cloud computers) where direct port 443 egress is blocked.
//! This module resolves standard proxy environment variables, performs HTTP CONNECT
//! tunneling when needed, and attaches `User-Agent: aixnn-cli/<version>` for WAF allowlisting.

use base64::{engine::general_purpose::STANDARD, Engine};
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    client_async_tls_with_config, connect_async_with_config,
    tungstenite::{
        client::IntoClientRequest,
        http::header::{HeaderValue, USER_AGENT},
        protocol::WebSocketConfig,
        Error as WsError,
    },
    MaybeTlsStream, WebSocketStream,
};
use url::Url;

const WS_USER_AGENT: &str = concat!("aixnn-cli/", env!("CARGO_PKG_VERSION"));
const PROXY_HANDSHAKE_MAX_BYTES: usize = 8192;

fn first_non_empty_env(names: &[&str], env_lookup: &impl Fn(&str) -> Option<String>) -> Option<String> {
    for name in names {
        if let Some(val) = env_lookup(name) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn normalize_host_for_no_proxy(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

fn matches_no_proxy(target_host: &str, target_port: Option<u16>, no_proxy: &str) -> bool {
    let host = normalize_host_for_no_proxy(target_host);
    if host.is_empty() {
        return false;
    }
    for raw_entry in no_proxy.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if raw_entry == "*" {
            return true;
        }
        let (entry_host_raw, entry_port) = if let Some(rest) = raw_entry.strip_prefix('[') {
            if let Some((ip_part, after)) = rest.split_once(']') {
                let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
                (ip_part, port)
            } else {
                (raw_entry, None)
            }
        } else if let Some((h, p)) = raw_entry.rsplit_once(':') {
            // Only treat `:suffix` as a port if it parses as u16; otherwise keep full IPv6 literal.
            if let Ok(port) = p.parse::<u16>() {
                (h, Some(port))
            } else {
                (raw_entry, None)
            }
        } else {
            (raw_entry, None)
        };

        if entry_port.is_some() && entry_port != target_port {
            continue;
        }
        let pattern = normalize_host_for_no_proxy(entry_host_raw);
        if pattern.is_empty() {
            continue;
        }
        let bare = pattern.trim_start_matches('.');
        if host == bare || host.ends_with(&format!(".{bare}")) {
            return true;
        }
    }
    false
}

/// 根据目标 URL (`ws://` / `wss://`) 与环境变量解析适用的 HTTP 代理地址。
/// 若命中 `no_proxy` / `NO_PROXY`，或环境变量未配置代理，则返回 `None`。
pub fn resolve_proxy_for_url(
    target_url: &str,
    env_lookup: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    let parsed = Url::parse(target_url).ok()?;
    let host = parsed.host_str()?;
    let port = parsed.port_or_known_default();
    if let Some(no_proxy) = first_non_empty_env(&["no_proxy", "NO_PROXY"], &env_lookup) {
        if matches_no_proxy(host, port, &no_proxy) {
            return None;
        }
    }
    match parsed.scheme() {
        "wss" | "https" => {
            first_non_empty_env(&["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"], &env_lookup)
        }
        "ws" | "http" => {
            first_non_empty_env(&["http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"], &env_lookup)
        }
        _ => None,
    }
}

fn format_authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub(crate) async fn establish_http_connect_tunnel(
    proxy_url: &str,
    target_host: &str,
    target_port: u16,
) -> io::Result<TcpStream> {
    let parsed_proxy = Url::parse(proxy_url)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid proxy URL: {e}")))?;
    if parsed_proxy.scheme() != "http" {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported WebSocket proxy scheme `{}`; only http:// CONNECT proxies are supported", parsed_proxy.scheme()),
        ));
    }
    let proxy_host = parsed_proxy
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "proxy URL missing host"))?;
    let proxy_port = parsed_proxy.port_or_known_default().unwrap_or(8080);

    let mut stream = TcpStream::connect((proxy_host, proxy_port)).await?;
    // 禁用 Nagle 算法，避免 HTTP CONNECT 隧道内 TLS 握手与 QUIC-over-WS 小包触发 40-200ms 延迟确认卡顿。
    let _ = stream.set_nodelay(true);
    let authority = format_authority(target_host, target_port);
    let mut connect_req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {WS_USER_AGENT}\r\n"
    );
    if !parsed_proxy.username().is_empty() || parsed_proxy.password().is_some() {
        let user = parsed_proxy.username();
        let pass = parsed_proxy.password().unwrap_or("");
        let encoded = STANDARD.encode(format!("{user}:{pass}").as_bytes());
        connect_req.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
    }
    connect_req.push_str("\r\n");
    stream.write_all(connect_req.as_bytes()).await?;
    stream.flush().await?;

    // 逐字节读取响应头直到 `\r\n\r\n`，确保绝不预读后续 TLS ServerHello 字节。
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        if head.len() >= PROXY_HANDSHAKE_MAX_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "proxy CONNECT response header exceeded 8192 bytes",
            ));
        }
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "proxy closed connection during CONNECT handshake",
            ));
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }

    let head_str = String::from_utf8_lossy(&head);
    let status_line = head_str.lines().next().unwrap_or("").trim();
    // Never copy a proxy-supplied reason phrase into health.json or session.log.
    let mut fields = status_line.split_ascii_whitespace();
    if !matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err(io::Error::other("invalid proxy CONNECT response"));
    }
    match fields.next() {
        Some("200") => Ok(stream),
        Some("407") => Err(io::Error::other(
            "HTTP 407 Proxy Authentication Required. Run aixnn-cli daemon restart from a shell with working proxy credentials.",
        )),
        Some(code) if code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()) => {
            Err(io::Error::other(format!("proxy CONNECT to {authority} rejected: HTTP {code}")))
        }
        _ => Err(io::Error::other("invalid proxy CONNECT status")),
    }
}

/// 连接 WebSocket（`ws://` 或 `wss://`）：自动附带 `User-Agent`，并在存在匹配的
/// `http_proxy` / `https_proxy` 时先通过 HTTP `CONNECT` 建立隧道再完成 TLS + WS 握手。
pub async fn connect_websocket_with_config(
    url: &str,
    config: Option<WebSocketConfig>,
) -> Result<
    (
        WebSocketStream<MaybeTlsStream<TcpStream>>,
        tokio_tungstenite::tungstenite::handshake::client::Response,
    ),
    WsError,
> {
    let mut request = url.into_client_request()?;
    if !request.headers().contains_key(USER_AGENT) {
        if let Ok(ua) = HeaderValue::from_str(WS_USER_AGENT) {
            request.headers_mut().insert(USER_AGENT, ua);
        }
    }

    let proxy_url = resolve_proxy_for_url(url, |name| std::env::var(name).ok());
    let Some(proxy) = proxy_url else {
        return connect_async_with_config(request, config, false).await;
    };

    let parsed = Url::parse(url)
        .map_err(|e| WsError::Io(io::Error::new(io::ErrorKind::InvalidInput, e.to_string())))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| WsError::Io(io::Error::new(io::ErrorKind::InvalidInput, "WS URL missing host")))?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| WsError::Io(io::Error::new(io::ErrorKind::InvalidInput, "WS URL missing port")))?;

    let tcp_tunnel = establish_http_connect_tunnel(&proxy, host, port)
        .await
        .map_err(WsError::Io)?;
    client_async_tls_with_config(request, tcp_tunnel, config, None).await
}

/// 使用默认 WebSocketConfig 建立连接（支持 `http_proxy` / `https_proxy` 与 `User-Agent`）。
pub async fn connect_websocket(
    url: &str,
) -> Result<
    (
        WebSocketStream<MaybeTlsStream<TcpStream>>,
        tokio_tungstenite::tungstenite::handshake::client::Response,
    ),
    WsError,
> {
    connect_websocket_with_config(url, None).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use std::collections::HashMap;
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::Message;

    #[test]
    fn resolve_proxy_respects_scheme_and_no_proxy_rules() {
        let mut env = HashMap::new();
        env.insert("https_proxy", "http://hatch-egress-proxy:3128");
        env.insert("http_proxy", "http://plain-proxy:3128");
        env.insert("no_proxy", "localhost,127.0.0.1,.internal.local");
        let lookup = |k: &str| env.get(k).map(|s| (*s).to_owned());

        assert_eq!(
            resolve_proxy_for_url("wss://aixnn.com/v1/rendezvous/ws", lookup).as_deref(),
            Some("http://hatch-egress-proxy:3128")
        );
        assert_eq!(
            resolve_proxy_for_url("ws://example.com/ws", lookup).as_deref(),
            Some("http://plain-proxy:3128")
        );
        assert_eq!(
            resolve_proxy_for_url("ws://127.0.0.1:8080/ws", lookup),
            None
        );
        assert_eq!(
            resolve_proxy_for_url("wss://api.internal.local/ws", lookup),
            None
        );
    }

    #[tokio::test]
    async fn establish_http_connect_tunnel_completes_websocket_over_mock_proxy() {
        // 1. 启动本地 WebSocket 服务端。
        let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_listener.local_addr().unwrap();
        let (ua_tx, ua_rx) = tokio::sync::oneshot::channel::<String>();
        tokio::spawn(async move {
            let (tcp, _) = ws_listener.accept().await.unwrap();
            let mut ua_tx = Some(ua_tx);
            let mut ws = tokio_tungstenite::accept_hdr_async(
                tcp,
                |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                 resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                    if let Some(tx) = ua_tx.take() {
                        let ua = req
                            .headers()
                            .get(USER_AGENT)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let _ = tx.send(ua);
                    }
                    Ok(resp)
                },
            )
            .await
            .unwrap();
            ws.send(Message::Text("proxied-hello".into())).await.unwrap();
        });

        // 2. 启动本地 HTTP CONNECT 代理，校验 CONNECT 目标与头后双向透传字节流。
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let (connect_tx, connect_rx) = tokio::sync::oneshot::channel::<String>();
        tokio::spawn(async move {
            let (mut client_sock, _) = proxy_listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if client_sock.read(&mut b).await.unwrap() == 0 {
                    break;
                }
                head.push(b[0]);
            }
            let req_text = String::from_utf8_lossy(&head).into_owned();
            let _ = connect_tx.send(req_text);
            let mut upstream = TcpStream::connect(ws_addr).await.unwrap();
            client_sock
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client_sock, &mut upstream).await;
        });

        let proxy_url = format!("http://{proxy_addr}");
        let tunnel = establish_http_connect_tunnel(&proxy_url, "127.0.0.1", ws_addr.port())
            .await
            .unwrap();
        let target_url = format!("ws://{ws_addr}/v1/rendezvous/ws");
        let mut req = target_url.into_client_request().unwrap();
        req.headers_mut()
            .insert(USER_AGENT, HeaderValue::from_static(WS_USER_AGENT));
        let (mut ws_stream, _) = client_async_tls_with_config(req, tunnel, None, None)
            .await
            .unwrap();

        let connect_req = connect_rx.await.unwrap();
        assert!(
            connect_req.starts_with(&format!("CONNECT 127.0.0.1:{} HTTP/1.1", ws_addr.port())),
            "unexpected CONNECT request: {connect_req}"
        );
        let sent_ua = ua_rx.await.unwrap();
        assert_eq!(sent_ua, WS_USER_AGENT);

        let frame = ws_stream.next().await.unwrap().unwrap();
        assert_eq!(frame, Message::Text("proxied-hello".into()));
    }
}
