//! `aix-control` 跨设备 MCP 透传协议（`AXMC1\n`）与主控端回环 Streamable HTTP MCP 桥接。
//!
//! 设计意图：
//! - 协议层仅携带原始 JSON-RPC 2.0 `payload`，不在 AIXNN 中复制任何 `aix-control` 工具定义；
//!   被控端 `aix-control` 通过 `dive.aixuc.com` 自更新后，主控端与智能体无需升级 AIXNN 即可同步获得新工具；
//! - 帧前缀 `AXMC1\n` 严格复用 CTUN `CtunStreamKind::Control` 通道，并受 `ConnectionPermissions::aix_control`
//!   与被控端本地组件开关 `enabled` 双重门控；
//! - 主控端可选启动仅绑定 `127.0.0.1:<port>` 且强制 CSPRNG Bearer Token 校验的 HTTP Streamable MCP 桥，
//!   在底层 CTUN 会话断开或用户手动停止时自动关闭监听并回收资源。

use crate::ctun::{CtunConnection, CtunFrame, CtunStreamKind, GrantBinding};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tokio::sync::{watch, Mutex as TokioMutex};

/// CTUN `Control` 通道上区分 `aix-control` MCP 透传帧的固定前缀。
pub const AIX_CONTROL_MCP_PREFIX: &[u8] = b"AXMC1\n";
/// 严格对齐 `CtunStreamKind::Control.max_payload()`（1 MiB），避免超出底层帧上限导致发送被拒。
const MAX_WIRE_BYTES: usize = 1024 * 1024;

pub fn is_aix_control_mcp_payload(data: &[u8]) -> bool {
    data.starts_with(AIX_CONTROL_MCP_PREFIX)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AixControlMcpRequest {
    Status,
    JsonRpc { payload: Value },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteAixControlStatus {
    pub enabled: bool,
    pub installed: bool,
    #[serde(default)]
    pub version: Option<String>,
    pub update_domain: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AixControlMcpResponse {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub payload: Option<Value>,
    #[serde(default)]
    pub status: Option<RemoteAixControlStatus>,
}

pub fn encode_request(req: &AixControlMcpRequest) -> Result<Vec<u8>, String> {
    let mut out = Vec::from(AIX_CONTROL_MCP_PREFIX);
    let body = serde_json::to_vec(req).map_err(|e| format!("Failed encoding AXMC1 request: {e}"))?;
    out.extend_from_slice(&body);
    if out.len() > MAX_WIRE_BYTES {
        return Err("AXMC1 request exceeds 1 MiB CTUN Control limit".into());
    }
    Ok(out)
}

pub fn decode_request(data: &[u8]) -> Result<AixControlMcpRequest, String> {
    if !is_aix_control_mcp_payload(data) || data.len() > MAX_WIRE_BYTES {
        return Err("Malformed AXMC1 request frame".into());
    }
    serde_json::from_slice(&data[AIX_CONTROL_MCP_PREFIX.len()..])
        .map_err(|e| format!("Invalid AXMC1 request JSON: {e}"))
}

pub fn encode_response(resp: &AixControlMcpResponse) -> Result<Vec<u8>, String> {
    let mut out = Vec::from(AIX_CONTROL_MCP_PREFIX);
    let body =
        serde_json::to_vec(resp).map_err(|e| format!("Failed encoding AXMC1 response: {e}"))?;
    out.extend_from_slice(&body);
    if out.len() > MAX_WIRE_BYTES {
        return Err("AXMC1 response exceeds 1 MiB CTUN Control limit".into());
    }
    Ok(out)
}

pub fn decode_response(data: &[u8]) -> Result<AixControlMcpResponse, String> {
    if !is_aix_control_mcp_payload(data) || data.len() > MAX_WIRE_BYTES {
        return Err("Malformed AXMC1 response frame".into());
    }
    serde_json::from_slice(&data[AIX_CONTROL_MCP_PREFIX.len()..])
        .map_err(|e| format!("Invalid AXMC1 response JSON: {e}"))
}

/// 在已授权的 CTUN `Control` 通道上串行发送一次 `AXMC1\n` 请求并解码响应。
pub async fn send_remote_mcp_request(
    connection: &CtunConnection,
    binding: &GrantBinding,
    request_lock: &Arc<TokioMutex<()>>,
    request: &AixControlMcpRequest,
) -> Result<AixControlMcpResponse, String> {
    let payload = encode_request(request)?;
    let _guard = request_lock.lock().await;
    connection
        .send(CtunFrame {
            kind: CtunStreamKind::Control,
            binding: binding.clone(),
            payload,
        })
        .await
        .map_err(|e| format!("Failed sending AXMC1 frame: {e}"))?;
    let reply = connection
        .recv_bound(binding)
        .await
        .map_err(|e| format!("Failed receiving AXMC1 response: {e}"))?;
    if reply.kind != CtunStreamKind::Control {
        return Err("Unexpected stream kind in AXMC1 response".into());
    }
    crate::tool_response::check(&reply.payload)?;
    decode_response(&reply.payload)
}

/// 前端启动远程 MCP HTTP 桥接时的请求 DTO（snake_case 字段与 DTO 校验脚本对齐）。
#[derive(Clone, Debug, Deserialize)]
pub struct AixControlRemoteMcpStartRequest {
    pub ctun_id: String,
    pub device_id: String,
    #[serde(default)]
    pub local_port: Option<u16>,
}

/// 返回给前端展示与复制的远程 MCP HTTP 桥接句柄。
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AixControlRemoteMcpBridgeHandle {
    pub id: String,
    pub ctun_id: String,
    pub device_id: String,
    pub listen_addr: String,
    pub local_port: u16,
    pub mcp_url: String,
    pub bearer_token: String,
    pub mcp_client_config_json: String,
}

pub struct ActiveMcpBridge {
    pub handle: AixControlRemoteMcpBridgeHandle,
    pub cancel_tx: watch::Sender<bool>,
}

#[derive(Clone, Default)]
pub struct RemoteAixControlMcpState(pub Arc<Mutex<HashMap<String, ActiveMcpBridge>>>);

impl RemoteAixControlMcpState {
    pub fn list_handles(&self) -> Vec<AixControlRemoteMcpBridgeHandle> {
        self.0
            .lock()
            .map(|g| g.values().map(|b| b.handle.clone()).collect())
            .unwrap_or_default()
    }

    pub fn stop_bridge(&self, bridge_id: &str) -> bool {
        if let Ok(mut g) = self.0.lock() {
            if let Some(entry) = g.remove(bridge_id) {
                let _ = entry.cancel_tx.send(true);
                return true;
            }
        }
        false
    }

    /// 关闭指定 CTUN 会话关联的全部远程 MCP 桥接监听。
    pub fn stop_for_ctun(&self, ctun_id: &str) {
        if let Ok(mut g) = self.0.lock() {
            let keys: Vec<String> = g
                .iter()
                .filter(|(_, v)| v.handle.ctun_id == ctun_id)
                .map(|(k, _)| k.clone())
                .collect();
            for key in keys {
                if let Some(entry) = g.remove(&key) {
                    let _ = entry.cancel_tx.send(true);
                }
            }
        }
    }

    /// 退出时停止全部远程 MCP 透传桥接监听。
    pub fn stop_all(&self) {
        if let Ok(mut g) = self.0.lock() {
            for (_, entry) in g.drain() {
                let _ = entry.cancel_tx.send(true);
            }
        }
    }
}

/// 常量时间字节比较，防止 Bearer Token 校验泄露时序信息。
fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn generate_bearer_token() -> Result<String, String> {
    let mut raw = [0u8; 24];
    getrandom::fill(&mut raw).map_err(|_| "RNG unavailable for MCP bridge token".to_owned())?;
    Ok(format!("aixctl_remote_{}", URL_SAFE_NO_PAD.encode(raw)))
}

#[derive(Clone)]
struct BridgeCtx {
    ctun_id: String,
    device_id: String,
    bearer_token: String,
    connection: CtunConnection,
    binding: GrantBinding,
    request_lock: Arc<TokioMutex<()>>,
}

static NEXT_BRIDGE_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn build_bridge_router(ctx: BridgeCtx) -> Router {
    Router::new()
        .route("/health", get(handle_health))
        .route("/mcp", get(handle_mcp_info).post(handle_mcp_post))
        .with_state(ctx)
}

async fn handle_health(State(ctx): State<BridgeCtx>) -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "service": "aixnn-remote-aix-control-mcp",
        "device_id": ctx.device_id,
        "ctun_id": ctx.ctun_id,
        "passthrough": true,
    }))
}

async fn handle_mcp_info(State(ctx): State<BridgeCtx>) -> impl IntoResponse {
    Json(json!({
        "service": "aixnn-remote-aix-control-mcp",
        "protocolVersion": "2025-06-18",
        "device_id": ctx.device_id,
        "authRequired": true,
        "passthrough": true,
    }))
}

fn bearer_authorized(headers: &HeaderMap, expected: &str) -> bool {
    let provided = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .unwrap_or("")
        .trim();
    constant_time_eq_bytes(provided.as_bytes(), expected.as_bytes())
}

async fn handle_mcp_post(
    State(ctx): State<BridgeCtx>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    if !bearer_authorized(&headers, &ctx.bearer_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }
    let req = AixControlMcpRequest::JsonRpc { payload };
    match send_remote_mcp_request(&ctx.connection, &ctx.binding, &ctx.request_lock, &req).await {
        Ok(resp) if resp.ok => match resp.payload {
            Some(v) if !v.is_null() => (StatusCode::OK, Json(v)).into_response(),
            _ => (StatusCode::ACCEPTED, Json(json!({}))).into_response(),
        },
        Ok(resp) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "jsonrpc": "2.0",
                "error": {
                    "code": -32000,
                    "message": resp.error.unwrap_or_else(|| "Remote aix-control rejected MCP call".to_owned()),
                }
            })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "jsonrpc": "2.0",
                "error": { "code": -32001, "message": err }
            })),
        )
            .into_response(),
    }
}

/// 单个 Fleet 并发目标节点描述（与前端请求 DTO 字段严格对齐）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AixControlFleetTarget {
    pub ctun_id: String,
    pub device_id: String,
    #[serde(default)]
    pub device_name: Option<String>,
}

/// 多设备并发 MCP 工具广播请求（最多 32 台并发，每台均独立走 CTUN 权限校验）。
#[derive(Clone, Debug, Deserialize)]
pub struct AixControlFleetBroadcastRequest {
    pub targets: Vec<AixControlFleetTarget>,
    pub tool_name: String,
    #[serde(default)]
    pub arguments: Value,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// 单个节点并发执行结果。
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AixControlFleetNodeResult {
    pub ctun_id: String,
    pub device_id: String,
    pub device_name: Option<String>,
    pub ok: bool,
    pub elapsed_ms: u64,
    pub payload: Option<Value>,
    pub error: Option<String>,
}

/// 多设备并发广播聚合报告。
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AixControlFleetBroadcastReport {
    pub tool_name: String,
    pub total: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub total_elapsed_ms: u64,
    pub results: Vec<AixControlFleetNodeResult>,
}

/// 单次 Fleet 广播最大并发节点数。
pub const MAX_FLEET_TARGETS: usize = 32;

/// 校验 Fleet 广播请求并返回钳位后的单节点超时毫秒数（`1000..=120000`）。
pub fn validate_fleet_broadcast(req: &AixControlFleetBroadcastRequest) -> Result<u64, String> {
    if req.targets.is_empty() {
        return Err("Fleet broadcast requires at least one target device".into());
    }
    if req.targets.len() > MAX_FLEET_TARGETS {
        return Err(format!(
            "Fleet broadcast target count exceeds limit ({MAX_FLEET_TARGETS})"
        ));
    }
    let tool = req.tool_name.trim();
    if tool.is_empty() || tool.len() > 80 {
        return Err("Invalid MCP tool name for fleet broadcast".into());
    }
    if tool.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("MCP tool name must not contain whitespace or control characters".into());
    }
    Ok(req.timeout_ms.unwrap_or(30_000).clamp(1_000, 120_000))
}

/// 构造标准 JSON-RPC 2.0 `tools/call` 请求载荷。
pub fn build_tools_call_jsonrpc(id: u64, tool_name: &str, arguments: &Value) -> Value {
    let args = if arguments.is_object() {
        arguments.clone()
    } else {
        json!({})
    };
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": tool_name.trim(),
            "arguments": args,
        }
    })
}

/// 并发扇出执行多设备 `AXMC1\n` MCP 工具调用（单节点失败/超时完全隔离，绝不阻塞其余节点）。
pub async fn run_fleet_broadcast(
    targets: Vec<(
        AixControlFleetTarget,
        Result<(CtunConnection, GrantBinding, Arc<TokioMutex<()>>), String>,
    )>,
    tool_name: &str,
    arguments: Value,
    timeout_ms: u64,
) -> AixControlFleetBroadcastReport {
    let started_all = std::time::Instant::now();
    let total = targets.len();
    let mut join_set = tokio::task::JoinSet::new();
    let tool_owned = tool_name.trim().to_owned();
    let base_id = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1);

    for (idx, (target, auth_res)) in targets.into_iter().enumerate() {
        let tool = tool_owned.clone();
        let args = arguments.clone();
        let req_id = base_id.saturating_add(idx as u64);
        join_set.spawn(async move {
            let t0 = std::time::Instant::now();
            let (conn, binding, lock) = match auth_res {
                Ok(triple) => triple,
                Err(err) => {
                    return (
                        idx,
                        AixControlFleetNodeResult {
                            ctun_id: target.ctun_id,
                            device_id: target.device_id,
                            device_name: target.device_name,
                            ok: false,
                            elapsed_ms: t0.elapsed().as_millis() as u64,
                            payload: None,
                            error: Some(err),
                        },
                    );
                }
            };
            let rpc = AixControlMcpRequest::JsonRpc {
                payload: build_tools_call_jsonrpc(req_id, &tool, &args),
            };
            let outcome = tokio::time::timeout(
                std::time::Duration::from_millis(timeout_ms),
                send_remote_mcp_request(&conn, &binding, &lock, &rpc),
            )
            .await;
            let node_res = match outcome {
                Ok(Ok(resp)) if resp.ok => AixControlFleetNodeResult {
                    ctun_id: target.ctun_id,
                    device_id: target.device_id,
                    device_name: target.device_name,
                    ok: true,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    payload: resp.payload,
                    error: None,
                },
                Ok(Ok(resp)) => AixControlFleetNodeResult {
                    ctun_id: target.ctun_id,
                    device_id: target.device_id,
                    device_name: target.device_name,
                    ok: false,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    payload: resp.payload,
                    error: Some(
                        resp.error
                            .unwrap_or_else(|| "Remote aix-control rejected call".into()),
                    ),
                },
                Ok(Err(err)) => AixControlFleetNodeResult {
                    ctun_id: target.ctun_id,
                    device_id: target.device_id,
                    device_name: target.device_name,
                    ok: false,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    payload: None,
                    error: Some(err),
                },
                Err(_) => AixControlFleetNodeResult {
                    ctun_id: target.ctun_id,
                    device_id: target.device_id,
                    device_name: target.device_name,
                    ok: false,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    payload: None,
                    error: Some(format!("Timed out after {timeout_ms}ms")),
                },
            };
            (idx, node_res)
        });
    }

    let mut ordered = Vec::with_capacity(total);
    while let Some(joined) = join_set.join_next().await {
        if let Ok(item) = joined {
            ordered.push(item);
        }
    }
    ordered.sort_by_key(|(idx, _)| *idx);
    let results: Vec<AixControlFleetNodeResult> = ordered.into_iter().map(|(_, r)| r).collect();
    let succeeded = results.iter().filter(|r| r.ok).count();
    let failed = results.len().saturating_sub(succeeded);
    AixControlFleetBroadcastReport {
        tool_name: tool_owned,
        total,
        succeeded,
        failed,
        total_elapsed_ms: started_all.elapsed().as_millis() as u64,
        results,
    }
}

/// 在主控端启动仅绑定 `127.0.0.1:<port>` 的 Streamable HTTP MCP 透传桥接。
pub async fn start_remote_mcp_bridge(
    ctun_id: &str,
    device_id: &str,
    connection: CtunConnection,
    binding: GrantBinding,
    request_lock: Arc<TokioMutex<()>>,
    requested_port: Option<u16>,
    registry: RemoteAixControlMcpState,
) -> Result<AixControlRemoteMcpBridgeHandle, String> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", requested_port.unwrap_or(0)))
        .await
        .map_err(|e| format!("Failed to bind local remote MCP bridge port: {e}"))?;
    let local_port = listener
        .local_addr()
        .map_err(|e| format!("Failed to read local remote MCP bridge address: {e}"))?
        .port();
    let bearer_token = generate_bearer_token()?;
    let listen_addr = format!("127.0.0.1:{local_port}");
    let mcp_url = format!("http://{listen_addr}/mcp");
    let seq = NEXT_BRIDGE_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let id = format!("aixctl-mcp-{seq}");

    let server_key = format!("aixnn-control-{device_id}");
    let mcp_client_config_json = serde_json::to_string_pretty(&json!({
        "mcpServers": {
            server_key: {
                "type": "http",
                "url": mcp_url,
                "headers": {
                    "Authorization": format!("Bearer {bearer_token}")
                }
            }
        }
    }))
    .unwrap_or_else(|_| "{}".to_owned());

    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let ctx = BridgeCtx {
        ctun_id: ctun_id.to_owned(),
        device_id: device_id.to_owned(),
        bearer_token: bearer_token.clone(),
        connection: connection.clone(),
        binding,
        request_lock,
    };
    let app = build_bridge_router(ctx);
    let reg_cleanup = registry.clone();
    let bridge_id_cleanup = id.clone();

    tokio::spawn(async move {
        let server = axum::serve(listener, app).with_graceful_shutdown(async move {
            tokio::select! {
                _ = async {
                    loop {
                        if *cancel_rx.borrow_and_update() {
                            break;
                        }
                        if cancel_rx.changed().await.is_err() {
                            break;
                        }
                    }
                } => {}
                _ = connection.closed() => {}
            }
        });
        let _ = server.await;
        if let Ok(mut g) = reg_cleanup.0.lock() {
            g.remove(&bridge_id_cleanup);
        }
    });

    let handle = AixControlRemoteMcpBridgeHandle {
        id: id.clone(),
        ctun_id: ctun_id.to_owned(),
        device_id: device_id.to_owned(),
        listen_addr,
        local_port,
        mcp_url,
        bearer_token,
        mcp_client_config_json,
    };
    let mut guard = registry
        .0
        .lock()
        .map_err(|_| "Remote MCP bridge registry lock poisoned".to_owned())?;
    guard.insert(
        id,
        ActiveMcpBridge {
            handle: handle.clone(),
            cancel_tx,
        },
    );
    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn axmc1_wire_roundtrip_and_oversize_rejected() {
        let req = AixControlMcpRequest::JsonRpc {
            payload: json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
        };
        let encoded = encode_request(&req).unwrap();
        assert!(is_aix_control_mcp_payload(&encoded));
        let decoded = decode_request(&encoded).unwrap();
        match decoded {
            AixControlMcpRequest::JsonRpc { payload } => {
                assert_eq!(payload["method"], "tools/list");
            }
            _ => panic!("expected JsonRpc request"),
        }

        let resp = AixControlMcpResponse {
            ok: true,
            error: None,
            payload: Some(json!({ "jsonrpc": "2.0", "id": 1, "result": { "tools": [] } })),
            status: None,
        };
        let enc_resp = encode_response(&resp).unwrap();
        let dec_resp = decode_response(&enc_resp).unwrap();
        assert!(dec_resp.ok);
        assert_eq!(dec_resp.payload.unwrap()["id"], 1);

        let huge = vec![b'a'; MAX_WIRE_BYTES + 16];
        let mut bad = Vec::from(AIX_CONTROL_MCP_PREFIX);
        bad.extend_from_slice(&huge);
        assert!(decode_request(&bad).is_err());
        assert!(decode_response(&bad).is_err());
    }

    #[test]
    fn bearer_authorization_is_strict() {
        let mut headers = HeaderMap::new();
        assert!(!bearer_authorized(&headers, "secret-token"));
        headers.insert("authorization", "Bearer wrong-token".parse().unwrap());
        assert!(!bearer_authorized(&headers, "secret-token"));
        headers.insert("authorization", "Bearer secret-token".parse().unwrap());
        assert!(bearer_authorized(&headers, "secret-token"));
    }

    #[tokio::test]
    async fn bridge_http_enforces_bearer_auth() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_cfg = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = rustls::pki_types::CertificateDer::from(srv_cfg.cert.der().to_vec());
        let key =
            rustls::pki_types::PrivatePkcs8KeyDer::from(srv_cfg.signing_key.serialize_der());
        let server_ep = crate::ctun::CtunEndpoint::bind_pinned_identity(
            cert.clone(),
            key,
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let client_ep = crate::ctun::pinned_client(cert).unwrap();
        let addr = server_ep.local_addr().unwrap();
        let binding = GrantBinding {
            session_grant_id: "direct:00000000-0000-0000-0000-000000000001".into(),
            access_grant_id: "00000000-0000-0000-0000-000000000002".into(),
            nonce: "nonce-1234567890abcd".into(),
        };
        let registry = Arc::new(crate::ctun::GrantRegistry::default());
        registry.allow_scoped(binding.clone(), &[CtunStreamKind::Control]);

        let accept_task = tokio::spawn({
            let binding = binding.clone();
            let registry = registry.clone();
            async move {
                let conn = server_ep.accept(registry).await.unwrap();
                let frame = conn.recv_bound(&binding).await.unwrap();
                let _ = decode_request(&frame.payload).unwrap();
                let reply = encode_response(&AixControlMcpResponse {
                    ok: true,
                    error: None,
                    payload: Some(json!({ "jsonrpc": "2.0", "id": 1, "result": { "ok": true } })),
                    status: None,
                })
                .unwrap();
                conn.send(CtunFrame {
                    kind: CtunStreamKind::Control,
                    binding,
                    payload: reply,
                })
                .await
                .unwrap();
                // 保持连接存活直到测试客户端读取完响应，避免 QUIC close 抢跑
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        });
        let conn = crate::ctun::connect_pinned(&client_ep, addr, registry)
            .await
            .unwrap();
        let ctx = BridgeCtx {
            ctun_id: "ctun-1".into(),
            device_id: "dev-1".into(),
            bearer_token: "aixctl_test_token".into(),
            connection: conn,
            binding,
            request_lock: Arc::new(TokioMutex::new(())),
        };
        let app = build_bridge_router(ctx);
        let (tx, mut rx) = watch::channel(false);
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = rx.changed().await;
                })
                .await;
        });

        let client = reqwest::Client::new();
        let unauth = client
            .post(format!("http://127.0.0.1:{port}/mcp"))
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        let ok = client
            .post(format!("http://127.0.0.1:{port}/mcp"))
            .bearer_auth("aixctl_test_token")
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), reqwest::StatusCode::OK);
        let body: Value = ok.json().await.unwrap();
        assert_eq!(body["result"]["ok"], true);

        let _ = tx.send(true);
        let _ = accept_task.await;
        let _ = srv.await;
    }

    #[test]
    fn fleet_broadcast_validation_and_jsonrpc_builder() {
        let empty = AixControlFleetBroadcastRequest {
            targets: vec![],
            tool_name: "node_info".into(),
            arguments: json!({}),
            timeout_ms: None,
        };
        assert!(validate_fleet_broadcast(&empty).is_err());

        let too_many: Vec<AixControlFleetTarget> = (0..=MAX_FLEET_TARGETS)
            .map(|i| AixControlFleetTarget {
                ctun_id: format!("c-{i}"),
                device_id: format!("d-{i}"),
                device_name: None,
            })
            .collect();
        assert!(validate_fleet_broadcast(&AixControlFleetBroadcastRequest {
            targets: too_many,
            tool_name: "node_info".into(),
            arguments: json!({}),
            timeout_ms: None,
        })
        .is_err());

        let bad_tool = AixControlFleetBroadcastRequest {
            targets: vec![AixControlFleetTarget {
                ctun_id: "c-1".into(),
                device_id: "d-1".into(),
                device_name: None,
            }],
            tool_name: "bad tool".into(),
            arguments: json!({}),
            timeout_ms: None,
        };
        assert!(validate_fleet_broadcast(&bad_tool).is_err());

        let low = AixControlFleetBroadcastRequest {
            targets: vec![AixControlFleetTarget {
                ctun_id: "c-1".into(),
                device_id: "d-1".into(),
                device_name: Some("Mac".into()),
            }],
            tool_name: "desktop_ask".into(),
            arguments: json!({ "goal": "scroll down" }),
            timeout_ms: Some(500),
        };
        assert_eq!(validate_fleet_broadcast(&low).unwrap(), 1_000);

        let high = AixControlFleetBroadcastRequest {
            timeout_ms: Some(999_999),
            ..low
        };
        assert_eq!(validate_fleet_broadcast(&high).unwrap(), 120_000);

        let rpc = build_tools_call_jsonrpc(7, "desktop_ask", &json!({ "goal": "scroll down" }));
        assert_eq!(rpc["jsonrpc"], "2.0");
        assert_eq!(rpc["id"], 7);
        assert_eq!(rpc["method"], "tools/call");
        assert_eq!(rpc["params"]["name"], "desktop_ask");
        assert_eq!(rpc["params"]["arguments"]["goal"], "scroll down");
    }
}
