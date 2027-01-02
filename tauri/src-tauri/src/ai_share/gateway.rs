//! Rust AI Share Policy Gateway (loopback HTTP/SSE + Orca WebSocket passthrough).
//!
//! Responsibilities:
//! - Authenticates every incoming request via either:
//!   1. `X-Aixnn-Peer-Token` (minted per active CTUN `device.connect` session), or
//!   2. `Authorization: Bearer aixnn_ai_...` / `x-api-key: aixnn_ai_...` (Scoped Proxy Token).
//! - Enforces global AI share switch, per-tool share switch (default OFF), per-device
//!   whitelist, per-session allowed AI tool subset, and the 10,000,000-token count limit
//!   (count-only, zero billing).
//! - Tracks active in-flight stream abort handles per `(device_id, tool_id)` so clicking
//!   "Disconnect" immediately aborts streaming responses and WebSocket sessions.
//! - Routes traffic to upstream `cli-proxy-api` when running, or directly via built-in
//!   Rust HTTP/SSE/WS forwarding (plus Orca WS `127.0.0.1:8765/ws`) when `cli-proxy-api`
//!   is not yet installed.

use crate::ai_share::accounts::ensure_fresh_credential;
use crate::ai_share::cpa_core::CpaCoreManager;
use crate::ai_share::policy::{AiPolicyStore, AuthorizeOutcome, GLOBAL_TOKEN_SCOPE};
use crate::ai_share::token_meter::StreamUsageObserver;
use crate::ai_share::types::{AiToolId, PeerGrantByToken};
use crate::ai_share::vault::AiCredentialVault;
use axum::{
    body::Body,
    extract::{
        ws::{Message as AxumWsMsg, WebSocketUpgrade},
        Path as AxumPath, Request, State,
    },
    http::{HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{any, get},
    Json, Router,
};
use futures_util::{stream, SinkExt, StreamExt};
use serde_json::json;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::Message as TungWsMsg;

/// Shared mutable state backing both Tauri IPC commands and the live Axum gateway.
pub struct AiShareRuntime {
    pub policy: AiPolicyStore,
    pub vault: Arc<AiCredentialVault>,
    pub cpa: CpaCoreManager,
    pub peer_grants: PeerGrantByToken,
    pub active_streams: HashMap<u64, ActiveStreamEntry>,
    pub next_stream_id: u64,
    pub gateway_addr: Option<SocketAddr>,
    pub gateway_tls: Option<tokio_rustls::TlsAcceptor>,
    /// Tracks known connected/recent device names so the UI shows live connection badges.
    pub connected_devices: HashMap<String, String>,
    /// 受管 `aix-control` 状态（用于本地网关 `/mcp` 接口零漂移直接透传）。
    pub aix_control: Option<crate::aix_control_sidecar::AixControlSidecarState>,
}

pub struct ActiveStreamEntry {
    pub device_id: String,
    pub tool_id: String,
    pub cancel_tx: watch::Sender<bool>,
}

#[derive(Clone)]
pub struct GatewayContext {
    pub runtime: Arc<Mutex<AiShareRuntime>>,
    pub http_client: reqwest::Client,
}

/// 默认桌面 AI 分享网关监听端口，便于外部未安装 AIxNN 的设备直连 Orca 与 OpenAI/Anthropic 魔法链接。
pub const DEFAULT_AI_GATEWAY_PORT: u16 = 18319;

/// 启动策略校验网关：生产环境绑定 `0.0.0.0:18319`（或回退到可用端口）以便局域网/MagicDNS 直连，
/// 测试环境绑定 `127.0.0.1:0` 避免端口冲突；返回的 `SocketAddr` 始终规范化为回环连接地址（兼容 Windows）。
pub async fn start_loopback_gateway(
    runtime: Arc<Mutex<AiShareRuntime>>,
) -> Result<SocketAddr, String> {
    let listener = if cfg!(test) {
        tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("Failed to bind AI Share gateway: {e}"))?
    } else {
        match tokio::net::TcpListener::bind(("0.0.0.0", DEFAULT_AI_GATEWAY_PORT)).await {
            Ok(l) => l,
            Err(_) => tokio::net::TcpListener::bind("0.0.0.0:0")
                .await
                .map_err(|e| format!("Failed to bind AI Share gateway: {e}"))?,
        }
    };
    let raw_addr = listener
        .local_addr()
        .map_err(|e| format!("Failed to read AI Share gateway address: {e}"))?;
    let addr = SocketAddr::from(([127, 0, 0, 1], raw_addr.port()));
    let tls = {
        let mut guard = runtime.lock().map_err(|_| "AI runtime lock poisoned")?;
        guard.gateway_addr = Some(addr);
        guard.gateway_tls.clone()
    };

    let http_client = crate::tls::http_client_builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|e| format!("Failed to build AI gateway HTTP client: {e}"))?;

    let ctx = GatewayContext {
        runtime,
        http_client,
    };

    let app = Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/mcp", get(handle_aix_control_mcp_info).post(handle_aix_control_mcp_post))
        .route("/ws", get(handle_orca_ws))
        .route("/tool/:tool_id/ws", get(handle_tool_orca_ws))
        .route("/tool/:tool_id/*rest", any(handle_tool_scoped_http))
        .fallback(any(handle_generic_http))
        .with_state(ctx);

    tokio::spawn(super::transport::run(listener, app, tls));

    Ok(addr)
}

async fn handle_healthz() -> impl IntoResponse {
    Json(json!({ "ok": true, "service": "aixnn-ai-share-gateway" }))
}

/// 返回本机 `aix-control` MCP 透传接口元数据（版本管理域名固定为 `dive.aixuc.com`）。
async fn handle_aix_control_mcp_info(State(ctx): State<GatewayContext>) -> impl IntoResponse {
    let ctl = ctx
        .runtime
        .lock()
        .ok()
        .and_then(|g| g.aix_control.clone());
    match ctl {
        Some(state) => {
            let st = state.status_snapshot();
            Json(json!({
                "service": "aixnn-aix-control-mcp",
                "enabled": st.enabled,
                "installed": st.installed,
                "version": st.version,
                "update_domain": st.update_domain,
                "passthrough": true,
            }))
        }
        None => Json(json!({
            "service": "aixnn-aix-control-mcp",
            "enabled": false,
            "installed": false,
            "version": serde_json::Value::Null,
            "update_domain": crate::aix_control_sidecar::AIX_CONTROL_UPDATE_DOMAIN,
            "passthrough": true,
        })),
    }
}

/// 直接在网关 `/mcp` 接口透传 `aix-control` JSON-RPC 2.0 请求，复用网关现有 Bearer / Peer Token 鉴权。
async fn handle_aix_control_mcp_post(
    State(ctx): State<GatewayContext>,
    headers: HeaderMap,
    uri: Uri,
    Json(payload): Json<serde_json::Value>,
) -> Response {
    let (query_token, _) = extract_query_token_and_strip_path(&uri);
    let auth_ok = {
        let mut guard = match ctx.runtime.lock() {
            Ok(g) => g,
            Err(_) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": { "message": "Runtime lock unavailable" } })),
                )
                    .into_response();
            }
        };
        let peer_token = headers
            .get("x-aixnn-peer-token")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(pt) = peer_token {
            guard.peer_grants.contains_key(pt)
        } else {
            let bearer = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
                .or_else(|| headers.get("x-api-key").and_then(|v| v.to_str().ok()))
                .or(query_token.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            bearer.is_some_and(|tok| guard.policy.resolve_scoped_token(tok).is_some())
        }
    };
    if !auth_ok {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": { "message": "Unauthorized MCP gateway request" } })),
        )
            .into_response();
    }

    let ctl = ctx.runtime.lock().ok().and_then(|g| g.aix_control.clone());
    let Some(ctl) = ctl else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": { "message": "aix-control component is not attached" } })),
        )
            .into_response();
    };
    if !ctl.is_enabled() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": { "message": "aix-control component is disabled on this device" } })),
        )
            .into_response();
    }
    match ctl.forward_mcp_jsonrpc(payload).await {
        Ok(reply) if !reply.is_null() => (StatusCode::OK, Json(reply)).into_response(),
        Ok(_) => (StatusCode::ACCEPTED, Json(json!({}))).into_response(),
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": { "message": err } })),
        )
            .into_response(),
    }
}

async fn handle_orca_ws(
    ws: WebSocketUpgrade,
    uri: Uri,
    headers: HeaderMap,
    State(ctx): State<GatewayContext>,
) -> Response {
    let (query_token, _) = extract_query_token_and_strip_path(&uri);
    handle_ws_for_tool(ws, headers, query_token, ctx, "orca".to_string()).await
}

async fn handle_tool_orca_ws(
    ws: WebSocketUpgrade,
    AxumPath(tool_id): AxumPath<String>,
    uri: Uri,
    headers: HeaderMap,
    State(ctx): State<GatewayContext>,
) -> Response {
    let canonical = AiToolId::parse(&tool_id)
        .map(|t| t.as_str().to_string())
        .unwrap_or(tool_id);
    let (query_token, _) = extract_query_token_and_strip_path(&uri);
    handle_ws_for_tool(ws, headers, query_token, ctx, canonical).await
}

async fn handle_ws_for_tool(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    query_token: Option<String>,
    ctx: GatewayContext,
    tool_id: String,
) -> Response {
    let auth = match authorize_gateway_call(
        &ctx.runtime,
        &headers,
        query_token.as_deref(),
        Some(&tool_id),
        None,
    ) {
        Ok(a) => a,
        Err((status, msg)) => return (status, Json(json!({ "error": { "message": msg } }))).into_response(),
    };

    let target_url = {
        let port = match ctx.runtime.lock() {
            Ok(guard) => guard
                .vault
                .active_credential("orca")
                .ok()
                .flatten()
                .and_then(|(_, s)| s.extra.get("ws_port").and_then(|p| p.parse::<u16>().ok()))
                .unwrap_or(8765),
            Err(_) => 8765,
        };
        format!("ws://127.0.0.1:{port}/ws")
    };

    let (stream_id, mut cancel_rx) = register_active_stream(&ctx.runtime, &auth.device_id, &tool_id);
    let runtime_for_cleanup = ctx.runtime.clone();
    let device_id = auth.device_id.clone();

    ws.on_upgrade(move |mut client_ws| async move {
        let upstream_res = tokio_tungstenite::connect_async(&target_url).await;
        let Ok((mut upstream_ws, _)) = upstream_res else {
            let _ = client_ws
                .send(AxumWsMsg::Close(None))
                .await;
            unregister_active_stream(&runtime_for_cleanup, stream_id);
            return;
        };

        let mut char_count: u64 = 0;
        loop {
            tokio::select! {
                _ = wait_cancelled(&mut cancel_rx) => {
                    let _ = client_ws.send(AxumWsMsg::Close(None)).await;
                    let _ = upstream_ws.close(None).await;
                    break;
                }
                msg = client_ws.recv() => {
                    match msg {
                        Some(Ok(AxumWsMsg::Text(t))) => {
                            char_count = char_count.saturating_add(t.len() as u64);
                            if upstream_ws.send(TungWsMsg::Text(t)).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(AxumWsMsg::Binary(b))) => {
                            char_count = char_count.saturating_add(b.len() as u64);
                            if upstream_ws.send(TungWsMsg::Binary(b)).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(AxumWsMsg::Ping(p))) => {
                            let _ = upstream_ws.send(TungWsMsg::Ping(p)).await;
                        }
                        Some(Ok(AxumWsMsg::Pong(p))) => {
                            let _ = upstream_ws.send(TungWsMsg::Pong(p)).await;
                        }
                        Some(Ok(AxumWsMsg::Close(_))) | Some(Err(_)) | None => break,
                    }
                }
                up = upstream_ws.next() => {
                    match up {
                        Some(Ok(TungWsMsg::Text(t))) => {
                            char_count = char_count.saturating_add(t.len() as u64);
                            if client_ws.send(AxumWsMsg::Text(t)).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(TungWsMsg::Binary(b))) => {
                            char_count = char_count.saturating_add(b.len() as u64);
                            if client_ws.send(AxumWsMsg::Binary(b)).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(TungWsMsg::Ping(p))) => {
                            let _ = client_ws.send(AxumWsMsg::Ping(p)).await;
                        }
                        Some(Ok(TungWsMsg::Pong(p))) => {
                            let _ = client_ws.send(AxumWsMsg::Pong(p)).await;
                        }
                        Some(Ok(TungWsMsg::Close(_))) | Some(Err(_)) | None => break,
                        _ => {}
                    }
                }
            }
        }
        if char_count > 0 {
            let est_tokens = (char_count + 3) / 4;
            if let Ok(mut guard) = runtime_for_cleanup.lock() {
                let _ = guard.policy.record_usage(&tool_id, &device_id, 0, est_tokens, est_tokens);
            }
        }
        unregister_active_stream(&runtime_for_cleanup, stream_id);
    })
}

async fn handle_tool_scoped_http(
    AxumPath((tool_id, rest)): AxumPath<(String, String)>,
    State(ctx): State<GatewayContext>,
    req: Request,
) -> Response {
    let canonical = AiToolId::parse(&tool_id)
        .map(|t| t.as_str().to_string())
        .unwrap_or(tool_id);
    let (query_token, _) = extract_query_token_and_strip_path(req.uri());
    let normalized_path = format!("/{}", rest.trim_start_matches('/'));
    forward_http_request(ctx, req, Some(canonical), query_token, normalized_path).await
}

async fn handle_generic_http(State(ctx): State<GatewayContext>, req: Request) -> Response {
    let (query_token, cleaned_path) = extract_query_token_and_strip_path(req.uri());
    forward_http_request(ctx, req, None, query_token, cleaned_path).await
}

async fn forward_http_request(
    ctx: GatewayContext,
    req: Request,
    explicit_tool: Option<String>,
    query_token: Option<String>,
    forward_path: String,
) -> Response {
    let method = req.method().clone();
    let headers = req.headers().clone();
    let body_bytes = match axum::body::to_bytes(req.into_body(), 16 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({ "error": { "message": "Request body exceeds 16 MiB limit" } })),
            )
                .into_response();
        }
    };

    let body_json: Option<serde_json::Value> = serde_json::from_slice(&body_bytes).ok();
    let inferred_tool = explicit_tool.or_else(|| infer_tool_from_request(&headers, &forward_path, body_json.as_ref()));

    let auth = match authorize_gateway_call(
        &ctx.runtime,
        &headers,
        query_token.as_deref(),
        inferred_tool.as_deref(),
        None,
    ) {
        Ok(a) => a,
        Err((status, msg)) => {
            return (status, Json(json!({ "error": { "message": msg } }))).into_response();
        }
    };
    let tool_str = auth.tool_id.clone();
    let tool_enum = AiToolId::parse(&tool_str).unwrap_or(AiToolId::Codex);

    let (cpa_base, cpa_key, vault) = {
        let mut guard = match ctx.runtime.lock() {
            Ok(g) => g,
            Err(_) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": { "message": "Runtime lock unavailable" } })),
                )
                    .into_response();
            }
        };
        let cpa_base = guard.cpa.running_base_url();
        let cpa_key = guard.cpa.internal_api_key().to_string();
        let vault = guard.vault.clone();
        (cpa_base, cpa_key, vault)
    };

    let (upstream_url, upstream_headers) = if let Some(base) = cpa_base {
        let mut h = Vec::new();
        h.push(("authorization".to_string(), format!("Bearer {cpa_key}")));
        if let Some(ct) = headers.get("content-type").and_then(|v| v.to_str().ok()) {
            h.push(("content-type".to_string(), ct.to_string()));
        }
        if let Some(ver) = headers.get("anthropic-version").and_then(|v| v.to_str().ok()) {
            h.push(("anthropic-version".to_string(), ver.to_string()));
        }
        (format!("{base}{forward_path}"), h)
    } else {
        // Built-in Rust direct fallback when cli-proxy-api is not yet installed/running.
        let (_rec, secret) = match ensure_fresh_credential(tool_enum, &vault).await {
            Ok(pair) => pair,
            Err(e) => {
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({ "error": { "message": e } })),
                )
                    .into_response();
            }
        };
        build_direct_upstream_target(tool_enum, &forward_path, &secret, &headers)
    };

    let req_method = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => {
            return (
                StatusCode::METHOD_NOT_ALLOWED,
                Json(json!({ "error": { "message": "Unsupported HTTP method" } })),
            )
                .into_response();
        }
    };

    let mut builder = ctx.http_client.request(req_method, &upstream_url);
    for (k, v) in upstream_headers {
        builder = builder.header(k, v);
    }
    if !body_bytes.is_empty() {
        builder = builder.body(body_bytes.to_vec());
    }

    let (stream_id, mut cancel_rx) =
        register_active_stream(&ctx.runtime, &auth.device_id, &tool_str);

    let send_fut = builder.send();
    let upstream_resp = tokio::select! {
        _ = wait_cancelled(&mut cancel_rx) => {
            unregister_active_stream(&ctx.runtime, stream_id);
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": { "message": "Device connection was disconnected by host" } })),
            )
                .into_response();
        }
        res = send_fut => match res {
            Ok(r) => r,
            Err(err) => {
                unregister_active_stream(&ctx.runtime, stream_id);
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({ "error": { "message": format!("Upstream request failed: {err}") } })),
                )
                    .into_response();
            }
        }
    };

    let status = StatusCode::from_u16(upstream_resp.status().as_u16())
        .unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = upstream_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_string();
    let is_sse = content_type.to_ascii_lowercase().contains("text/event-stream");

    let runtime_cleanup = ctx.runtime.clone();
    let device_id = auth.device_id.clone();
    let req_byte_len = body_bytes.len();
    let observer = StreamUsageObserver::new(req_byte_len, is_sse);

    // Zero-buffering chunk stream wrapped with disconnect cancellation and exact token metering.
    let body_stream = stream::unfold(
        Some((upstream_resp, observer, cancel_rx, runtime_cleanup, device_id, tool_str, stream_id)),
        |state_opt| async move {
            let (mut resp, mut obs, mut cancel_rx, runtime, dev_id, t_id, s_id) = state_opt?;
            tokio::select! {
                _ = wait_cancelled(&mut cancel_rx) => {
                    let counts = obs.finish();
                    if let Ok(mut guard) = runtime.lock() {
                        let _ = guard.policy.record_usage(&t_id, &dev_id, counts.input_tokens, counts.output_tokens, counts.total_tokens);
                    }
                    unregister_active_stream(&runtime, s_id);
                    Some((Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "disconnected")), None))
                }
                chunk = resp.chunk() => {
                    match chunk {
                        Ok(Some(bytes)) => {
                            obs.push_chunk(&bytes);
                            Some((Ok(bytes), Some((resp, obs, cancel_rx, runtime, dev_id, t_id, s_id))))
                        }
                        Ok(None) => {
                            let counts = obs.finish();
                            if let Ok(mut guard) = runtime.lock() {
                                let _ = guard.policy.record_usage(&t_id, &dev_id, counts.input_tokens, counts.output_tokens, counts.total_tokens);
                            }
                            unregister_active_stream(&runtime, s_id);
                            None
                        }
                        Err(err) => {
                            let counts = obs.finish();
                            if let Ok(mut guard) = runtime.lock() {
                                let _ = guard.policy.record_usage(&t_id, &dev_id, counts.input_tokens, counts.output_tokens, counts.total_tokens);
                            }
                            unregister_active_stream(&runtime, s_id);
                            Some((Err(std::io::Error::other(err.to_string())), None))
                        }
                    }
                }
            }
        },
    );

    let mut response = Response::builder()
        .status(status)
        .header("content-type", content_type);
    if is_sse {
        response = response
            .header("cache-control", "no-cache, no-transform")
            .header("x-accel-buffering", "no");
    }
    response
        .body(Body::from_stream(body_stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

struct AuthorizedGatewayCaller {
    device_id: String,
    tool_id: String,
}

/// 从请求 URI 中提取并剥离 `?token=...` 参数，既支持未装 AIxNN 设备通过魔法链接直连鉴权，
/// 也防止鉴权参数继续透传泄露至上游 API。
fn extract_query_token_and_strip_path(uri: &Uri) -> (Option<String>, String) {
    let path = uri.path();
    let Some(query) = uri.query() else {
        return (None, path.to_string());
    };
    let mut token: Option<String> = None;
    let mut kept: Vec<String> = Vec::new();
    for pair in query.split('&').filter(|s| !s.is_empty()) {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "token" {
                let decoded = percent_decode_query_component(v);
                if !decoded.trim().is_empty() {
                    token = Some(decoded.trim().to_string());
                }
                continue;
            }
        }
        kept.push(pair.to_string());
    }
    let cleaned = if kept.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{}", kept.join("&"))
    };
    (token, cleaned)
}

fn percent_decode_query_component(raw: &str) -> String {
    let mut bytes = Vec::with_capacity(raw.len());
    let src = raw.as_bytes();
    let mut i = 0;
    while i < src.len() {
        if src[i] == b'+' {
            bytes.push(b' ');
            i += 1;
        } else if src[i] == b'%' && i + 2 < src.len() {
            if let Ok(hex_str) = std::str::from_utf8(&src[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    bytes.push(val);
                    i += 3;
                    continue;
                }
            }
            bytes.push(src[i]);
            i += 1;
        } else {
            bytes.push(src[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn authorize_gateway_call(
    runtime: &Arc<Mutex<AiShareRuntime>>,
    headers: &HeaderMap,
    query_token: Option<&str>,
    requested_tool: Option<&str>,
    _model: Option<&str>,
) -> Result<AuthorizedGatewayCaller, (StatusCode, String)> {
    let mut guard = runtime
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Runtime lock unavailable".into()))?;

    // 1. Authenticate via CTUN session token (`X-Aixnn-Peer-Token`), header Bearer/x-api-key,
    //    or magic link query `?token=...`.
    let peer_token = headers
        .get("x-aixnn-peer-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (device_id, session_allowed_tools, scoped_tool) = if let Some(pt) = peer_token {
        let Some(grant) = guard.peer_grants.get(pt).cloned() else {
            return Err((
                StatusCode::UNAUTHORIZED,
                "Invalid or expired CTUN AI peer token".into(),
            ));
        };
        (grant.peer_device_id, Some(grant.allowed_tools), None)
    } else {
        let bearer = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
            .or_else(|| headers.get("x-api-key").and_then(|v| v.to_str().ok()))
            .or(query_token)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or((
                StatusCode::UNAUTHORIZED,
                "Missing AI gateway token".into(),
            ))?;
        let Some((tok_tool, dev_id, _dev_name)) = guard.policy.resolve_scoped_token(bearer) else {
            return Err((
                StatusCode::UNAUTHORIZED,
                "Invalid or revoked AI scoped proxy token".into(),
            ));
        };
        (dev_id, None, Some(tok_tool))
    };

    // 2. Determine target AI tool ID.
    // 全局 Token (`tool_id == "*"`) 根据请求路径/模型路由至对应工具；若未指定明确工具则匹配首个已对其授权的开启工具。
    let tool_id = if let Some(scoped) = scoped_tool {
        if scoped == GLOBAL_TOKEN_SCOPE {
            if let Some(req_tool) = requested_tool {
                req_tool.to_string()
            } else if let Some(first_enabled) =
                guard.policy.find_first_enabled_api_tool_for_device(&device_id)
            {
                first_enabled
            } else {
                return Err((
                    StatusCode::FORBIDDEN,
                    "Global token is not authorized for any enabled AI tool".into(),
                ));
            }
        } else {
            if let Some(req_tool) = requested_tool {
                if req_tool != scoped {
                    return Err((
                        StatusCode::FORBIDDEN,
                        format!("Scoped proxy token is bound to `{scoped}`, not `{req_tool}`"),
                    ));
                }
            }
            scoped
        }
    } else if let Some(req_tool) = requested_tool {
        req_tool.to_string()
    } else if let Some(allowed) = &session_allowed_tools {
        allowed
            .first()
            .cloned()
            .ok_or((StatusCode::FORBIDDEN, "No AI tools allowed for this session".into()))?
    } else {
        return Err((
            StatusCode::BAD_REQUEST,
            "Unable to determine target AI tool".into(),
        ));
    };

    // 3. Verify session-level AI tool selection when authenticated via CTUN peer token.
    if let Some(allowed) = &session_allowed_tools {
        if !allowed.iter().any(|t| t == &tool_id) {
            return Err((
                StatusCode::FORBIDDEN,
                format!("AI tool `{tool_id}` was not approved for this device session"),
            ));
        }
    }

    // 4. Verify host policy: global switch + tool switch + device whitelist + 10M token counter.
    match guard.policy.authorize_request(&tool_id, &device_id) {
        AuthorizeOutcome::Allowed { .. } => Ok(AuthorizedGatewayCaller { device_id, tool_id }),
        AuthorizeOutcome::QuotaExceeded { limit, used } => Err((
            StatusCode::TOO_MANY_REQUESTS,
            format!("Device token limit exceeded ({used} / {limit} tokens)"),
        )),
        AuthorizeOutcome::Denied(reason) => Err((StatusCode::FORBIDDEN, reason)),
    }
}

fn infer_tool_from_request(
    headers: &HeaderMap,
    path: &str,
    body_json: Option<&serde_json::Value>,
) -> Option<String> {
    if let Some(explicit) = headers
        .get("x-aixnn-tool")
        .and_then(|v| v.to_str().ok())
        .and_then(AiToolId::parse)
    {
        return Some(explicit.as_str().to_string());
    }
    if let Some(model) = body_json
        .and_then(|v| v.get("model"))
        .and_then(|v| v.as_str())
    {
        let m = model.to_ascii_lowercase();
        if m.contains("claude") {
            return Some("claude".into());
        }
        if m.contains("deepseek") {
            return Some("deepseek".into());
        }
        if m.contains("kimi") || m.contains("moonshot") {
            return Some("kimi".into());
        }
        if m.contains("grok") {
            return Some("grokbot".into());
        }
        if m.contains("gemini") || m.contains("antigravity") {
            return Some("antigravity".into());
        }
        if m.contains("muse") || m.contains("minimax") {
            return Some("muse".into());
        }
        if m.contains("orca") {
            return Some("orca".into());
        }
        if m.contains("gpt") || m.contains("codex") || m.starts_with("o1") || m.starts_with("o3") || m.starts_with("o4") {
            return Some("codex".into());
        }
    }
    if path.starts_with("/v1/messages") {
        return Some("claude".into());
    }
    if path.starts_with("/v1beta") {
        return Some("antigravity".into());
    }
    if path.starts_with("/v1/responses") {
        return Some("codex".into());
    }
    None
}

fn build_direct_upstream_target(
    tool: AiToolId,
    forward_path: &str,
    secret: &crate::ai_share::vault::StoredCredentialSecret,
    req_headers: &HeaderMap,
) -> (String, Vec<(String, String)>) {
    let default_base = match tool {
        AiToolId::Claude => "https://api.anthropic.com",
        AiToolId::Codex => "https://api.openai.com",
        AiToolId::Kimi => "https://api.kimi.com/coding",
        AiToolId::Antigravity => "https://generativelanguage.googleapis.com",
        AiToolId::Deepseek => "https://api.deepseek.com",
        AiToolId::Grokbot => "https://api.x.ai",
        AiToolId::Muse => "https://api.minimax.chat",
        _ => "https://api.openai.com",
    };
    let base = secret
        .base_url
        .as_deref()
        .unwrap_or(default_base)
        .trim_end_matches('/');
    // ChatGPT OAuth Codex base_url ends with `/backend-api/codex` and exposes `/responses`
    // directly rather than `/v1/responses`; strip `/v1` when forwarding OpenAI-style paths.
    let is_codex_chatgpt_oauth =
        tool == AiToolId::Codex && base.contains("chatgpt.com/backend-api/codex");
    let clean_path = if (is_codex_chatgpt_oauth || base.ends_with("/v1"))
        && forward_path.starts_with("/v1/")
    {
        forward_path.strip_prefix("/v1").unwrap_or(forward_path)
    } else {
        forward_path
    };
    let url = format!("{base}{clean_path}");
    let mut headers = Vec::new();
    if let Some(ct) = req_headers.get("content-type").and_then(|v| v.to_str().ok()) {
        headers.push(("content-type".to_string(), ct.to_string()));
    }
    match tool {
        AiToolId::Claude => {
            if let Some(key) = secret.api_key.as_deref() {
                headers.push(("x-api-key".into(), key.into()));
            } else if let Some(tok) = secret.access_token.as_deref() {
                headers.push(("authorization".into(), format!("Bearer {tok}")));
                headers.push(("anthropic-beta".into(), "oauth-2025-04-20".into()));
            }
            let ver = req_headers
                .get("anthropic-version")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("2023-06-01");
            headers.push(("anthropic-version".into(), ver.into()));
        }
        _ => {
            if let Some(tok) = secret.access_token.as_deref().or(secret.api_key.as_deref()) {
                headers.push(("authorization".into(), format!("Bearer {tok}")));
            }
            // Multi-workspace ChatGPT OAuth accounts require `chatgpt-account-id` on Codex calls.
            if is_codex_chatgpt_oauth {
                if let Some(account_id) = secret
                    .account_id
                    .as_deref()
                    .filter(|id| !id.trim().is_empty())
                {
                    headers.push(("chatgpt-account-id".into(), account_id.into()));
                }
            }
        }
    }
    (url, headers)
}

fn register_active_stream(
    runtime: &Arc<Mutex<AiShareRuntime>>,
    device_id: &str,
    tool_id: &str,
) -> (u64, watch::Receiver<bool>) {
    let (tx, rx) = watch::channel(false);
    let mut guard = runtime.lock().expect("runtime lock");
    let id = guard.next_stream_id;
    guard.next_stream_id = guard.next_stream_id.wrapping_add(1);
    guard.active_streams.insert(
        id,
        ActiveStreamEntry {
            device_id: device_id.to_string(),
            tool_id: tool_id.to_string(),
            cancel_tx: tx,
        },
    );
    (id, rx)
}

fn unregister_active_stream(runtime: &Arc<Mutex<AiShareRuntime>>, id: u64) {
    if let Ok(mut guard) = runtime.lock() {
        guard.active_streams.remove(&id);
    }
}

async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Immediately aborts all active HTTP/SSE/WebSocket streams for `(device_id, optional tool_id)`
/// and revokes matching active CTUN peer tokens.
pub fn cancel_device_streams(
    runtime: &mut AiShareRuntime,
    device_id: &str,
    tool_id: Option<&str>,
) {
    for entry in runtime.active_streams.values() {
        if entry.device_id == device_id && tool_id.is_none_or(|t| entry.tool_id == t) {
            let _ = entry.cancel_tx.send(true);
        }
    }
    if let Some(tool) = tool_id {
        for grant in runtime.peer_grants.values_mut() {
            if grant.peer_device_id == device_id {
                grant.allowed_tools.retain(|t| t != tool);
            }
        }
        runtime
            .peer_grants
            .retain(|_, grant| !grant.allowed_tools.is_empty());
    } else {
        runtime
            .peer_grants
            .retain(|_, grant| grant.peer_device_id != device_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ai_share::types::{PeerAiSessionGrant, QuotaResetPeriod, DEFAULT_DEVICE_TOKEN_LIMIT};
    use crate::ai_share::vault::VaultAccountRecord;
    use axum::{routing::post, Router};

    #[tokio::test]
    async fn gateway_enforces_whitelist_counts_tokens_blocks_over_limit_and_cancels() {
        let root = std::env::temp_dir().join(format!("aixnn-gw-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);

        // Spin up a mock OpenAI upstream server returning exact token usage.
        let mock_app = Router::new().route(
            "/v1/chat/completions",
            post(|| async {
                Json(json!({
                    "id": "chatcmpl-1",
                    "choices": [{ "message": { "role": "assistant", "content": "ok" } }],
                    "usage": { "prompt_tokens": 300, "completion_tokens": 200, "total_tokens": 500 }
                }))
            }),
        );
        let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(mock_listener, mock_app).await;
        });

        let mut policy = AiPolicyStore::load_or_init(root.clone()).unwrap();
        policy.set_tool_enabled(AiToolId::Codex, true).unwrap();
        policy
            .upsert_device_policy(
                AiToolId::Codex,
                "222333444555",
                "Grokbot Sandbox",
                true,
                Some(600),
                QuotaResetPeriod::Cumulative,
            )
            .unwrap();
        let scoped = policy
            .create_scoped_token(AiToolId::Codex, "222333444555", "Grokbot Sandbox", "grok")
            .unwrap();

        let vault = Arc::new(AiCredentialVault::at_dir_for_tests(root.join("vault")).unwrap());
        let mut secret = crate::ai_share::vault::StoredCredentialSecret::default();
        secret.api_key = Some("upstream-test-key".into());
        secret.base_url = Some(format!("http://{mock_addr}/v1"));
        vault
            .upsert_account(
                VaultAccountRecord {
                    id: String::new(),
                    tool_id: "codex".into(),
                    label: "Codex Test".into(),
                    email: None,
                    account_id: None,
                    plan_type: None,
                    auth_kind: "api_key".into(),
                    fingerprint: "fp".into(),
                    token_preview: "upst…key".into(),
                    expires_at: None,
                    can_refresh: false,
                    imported_at: "2026-12-13T00:00:00Z".into(),
                    last_checked_at: None,
                    last_status: None,
                    active: true,
                    encrypted_secret: String::new(),
                },
                &secret,
            )
            .unwrap();

        let cpa = CpaCoreManager::new(&root).unwrap();
        let mut peer_grants = HashMap::new();
        peer_grants.insert(
            "peer-tok-1".into(),
            PeerAiSessionGrant {
                session_id: "sess-1".into(),
                peer_device_id: "222333444555".into(),
                peer_label: "Grokbot Sandbox".into(),
                gateway_token: "peer-tok-1".into(),
                allowed_tools: vec!["codex".into()],
            },
        );
        let runtime = Arc::new(Mutex::new(AiShareRuntime {
            policy,
            vault,
            cpa,
            peer_grants,
            active_streams: HashMap::new(),
            next_stream_id: 1,
            gateway_addr: None,
            gateway_tls: None,
            connected_devices: HashMap::new(),
            aix_control: None,
        }));
        let gw_addr = start_loopback_gateway(runtime.clone()).await.unwrap();
        let client = reqwest::Client::new();

        // 1. First request consumes 500 of 600 tokens.
        let r1 = client
            .post(format!("http://{gw_addr}/v1/chat/completions"))
            .header("x-aixnn-peer-token", "peer-tok-1")
            .json(&json!({ "model": "gpt-4o", "messages": [] }))
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), 200);
        let _ = r1.text().await.unwrap();

        // 2. Second request via scoped token succeeds (500 < 600), reaching 1000 >= 600.
        let r2 = client
            .post(format!("http://{gw_addr}/tool/codex/v1/chat/completions"))
            .bearer_auth(&scoped.token)
            .json(&json!({ "model": "gpt-4o", "messages": [] }))
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), 200);
        let _ = r2.text().await.unwrap();

        // 3. Third request must fail with 429 Quota Exceeded.
        let r3 = client
            .post(format!("http://{gw_addr}/v1/chat/completions"))
            .header("x-aixnn-peer-token", "peer-tok-1")
            .json(&json!({ "model": "gpt-4o", "messages": [] }))
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), 429);

        // 4. Raising quota to default 10,000,000 allows again, then disconnect blocks.
        {
            let mut g = runtime.lock().unwrap();
            g.policy
                .upsert_device_policy(
                    AiToolId::Codex,
                    "222333444555",
                    "Grokbot Sandbox",
                    true,
                    Some(DEFAULT_DEVICE_TOKEN_LIMIT),
                    QuotaResetPeriod::Daily,
                )
                .unwrap();
            cancel_device_streams(&mut g, "222333444555", Some("codex"));
        }
        let r4 = client
            .post(format!("http://{gw_addr}/v1/chat/completions"))
            .header("x-aixnn-peer-token", "peer-tok-1")
            .json(&json!({ "model": "gpt-4o", "messages": [] }))
            .send()
            .await
            .unwrap();
        assert_eq!(r4.status(), 401);

        // 5. Verify magic-link query `?token=` auth works without headers and rejects invalid tokens.
        let r5 = client
            .post(format!("http://{gw_addr}/tool/codex/v1/chat/completions?token={}", scoped.token))
            .json(&json!({ "model": "gpt-4o", "messages": [] }))
            .send()
            .await
            .unwrap();
        assert_eq!(r5.status(), 200);

        let r_http_bad = client
            .post(format!("http://{gw_addr}/tool/codex/v1/chat/completions?token=invalid_tok"))
            .json(&json!({ "model": "gpt-4o", "messages": [] }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_http_bad.status(), 401);

        let ws_bad = tokio_tungstenite::connect_async(format!("ws://{gw_addr}/ws?token=invalid_tok"))
            .await
            .unwrap_err();
        match ws_bad {
            tokio_tungstenite::tungstenite::Error::Http(resp) => assert_eq!(resp.status(), 401),
            other => panic!("Expected HTTP 401 for bad WS magic token, got {other:?}"),
        }

        // 6. Global Token behaves as a unified virtual device across tools: denied on Codex until whitelisted,
        // allowed once whitelisted via upsert_device_policy, and immediately blocked upon revoke_global_token.
        let gtok = {
            let mut g = runtime.lock().unwrap();
            g.policy
                .create_global_token("手机直连", &[AiToolId::Orca])
                .unwrap()
        };
        let r_global_denied = client
            .post(format!("http://{gw_addr}/v1/chat/completions"))
            .bearer_auth(&gtok.token)
            .json(&json!({ "model": "gpt-4o", "messages": [] }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_global_denied.status(), 403);

        {
            let mut g = runtime.lock().unwrap();
            g.policy
                .upsert_device_policy(
                    AiToolId::Codex,
                    &gtok.summary.id,
                    "手机直连",
                    true,
                    Some(DEFAULT_DEVICE_TOKEN_LIMIT),
                    QuotaResetPeriod::Daily,
                )
                .unwrap();
        }
        let r_global_ok = client
            .post(format!("http://{gw_addr}/v1/chat/completions?token={}", gtok.token))
            .json(&json!({ "model": "unknown-model", "messages": [] }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_global_ok.status(), 200);

        {
            let mut g = runtime.lock().unwrap();
            assert!(g.policy.revoke_global_token(&gtok.summary.id).unwrap());
        }
        let r_global_revoked = client
            .post(format!("http://{gw_addr}/v1/chat/completions"))
            .bearer_auth(&gtok.token)
            .json(&json!({ "model": "unknown-model", "messages": [] }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_global_revoked.status(), 401);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn codex_direct_target_handles_chatgpt_oauth_and_api_key_routes() {
        let req_headers = HeaderMap::new();
        assert_eq!(
            infer_tool_from_request(&req_headers, "/v1/responses", None).as_deref(),
            Some("codex")
        );

        let mut oauth_secret = crate::ai_share::vault::StoredCredentialSecret::default();
        oauth_secret.access_token = Some("oauth-access".into());
        oauth_secret.account_id = Some("acct-team-1".into());
        oauth_secret.base_url = Some("https://chatgpt.com/backend-api/codex".into());

        let (url, headers) =
            build_direct_upstream_target(AiToolId::Codex, "/v1/responses", &oauth_secret, &req_headers);
        assert_eq!(url, "https://chatgpt.com/backend-api/codex/responses");
        assert!(headers.iter().any(|(k, v)| k == "authorization" && v == "Bearer oauth-access"));
        assert!(headers.iter().any(|(k, v)| k == "chatgpt-account-id" && v == "acct-team-1"));

        // Blank/whitespace account_id must not emit `chatgpt-account-id`.
        oauth_secret.account_id = Some("   ".into());
        let (_, blank_headers) =
            build_direct_upstream_target(AiToolId::Codex, "/v1/responses", &oauth_secret, &req_headers);
        assert!(!blank_headers.iter().any(|(k, _)| k == "chatgpt-account-id"));

        // Standard OpenAI API-key base keeps `/v1/responses` and omits `chatgpt-account-id`.
        let mut api_secret = crate::ai_share::vault::StoredCredentialSecret::default();
        api_secret.api_key = Some("sk-test-key".into());
        api_secret.account_id = Some("acct-ignored".into());
        api_secret.base_url = Some("https://api.openai.com/v1".into());
        let (api_url, api_headers) =
            build_direct_upstream_target(AiToolId::Codex, "/v1/responses", &api_secret, &req_headers);
        assert_eq!(api_url, "https://api.openai.com/v1/responses");
        assert!(api_headers.iter().any(|(k, v)| k == "authorization" && v == "Bearer sk-test-key"));
        assert!(!api_headers.iter().any(|(k, _)| k == "chatgpt-account-id"));
    }
}
