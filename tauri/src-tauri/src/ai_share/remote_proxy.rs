//! Consumer-side local loopback AI proxy bound to an authenticated CTUN `device.connect` session.
//!
//! Spawns:
//! 1. An internal `ForwardHub` listener targeting `__aixnn_ai_gateway__` on the host.
//! 2. A local Axum HTTP/SSE + WebSocket reverse proxy on `127.0.0.1:<port>` that
//!    automatically injects `X-Aixnn-Peer-Token`, so OpenAI/Anthropic/Gemini/Orca/Muse/Grokbot
//!    clients can connect to `http://127.0.0.1:<port>/v1` or `ws://127.0.0.1:<port>/ws`
//!    with zero custom headers.

use crate::ai_share::types::{RemoteAiCatalog, RemoteAiProxyHandle};
use axum::{
    body::Body,
    extract::{
        ws::{Message as AxumWsMsg, WebSocketUpgrade},
        Request, State,
    },
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{any, get},
    Json, Router,
};
use futures_util::{stream, SinkExt, StreamExt};
use serde_json::json;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message as TungWsMsg};

pub struct ActiveRemoteAiProxy {
    pub handle: RemoteAiProxyHandle,
    pub cancel_tx: watch::Sender<bool>,
}

#[derive(Clone, Default)]
pub struct RemoteAiProxyState(pub Arc<Mutex<HashMap<String, ActiveRemoteAiProxy>>>);

impl RemoteAiProxyState {
    /// 退出时停止全部远端 AI 代理监听任务。
    pub fn stop_all(&self) {
        if let Ok(mut guard) = self.0.lock() {
            for (_, removed) in guard.drain() {
                let _ = removed.cancel_tx.send(true);
            }
        }
    }
}

#[derive(Clone)]
struct RemoteProxyCtx {
    tunnel_port: u16,
    gateway_token: String,
    client: reqwest::Client,
}

static NEXT_PROXY_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Starts the consumer-side loopback HTTP/WS AI proxy over an active `ForwardHubHandle`.
pub async fn start_remote_ai_proxy(
    ctun_id: &str,
    device_id: &str,
    catalog: RemoteAiCatalog,
    tunnel_port: u16,
    requested_port: Option<u16>,
    cancel_tx: watch::Sender<bool>,
    mut cancel_rx: watch::Receiver<bool>,
) -> Result<ActiveRemoteAiProxy, String> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", requested_port.unwrap_or(0)))
        .await
        .map_err(|e| format!("Failed to bind local AI proxy port: {e}"))?;
    let local_port = listener
        .local_addr()
        .map_err(|e| format!("Failed to read local AI proxy address: {e}"))?
        .port();

    let client = crate::tls::http_client_builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|e| format!("HTTP client init failed: {e}"))?;

    let ctx = RemoteProxyCtx {
        tunnel_port,
        gateway_token: catalog.gateway_token.clone(),
        client,
    };

    let app = Router::new()
        .route("/ws", get(proxy_ws))
        .route("/tool/:tool_id/ws", get(proxy_ws))
        .fallback(any(proxy_http))
        .with_state(ctx);

    tokio::spawn(async move {
        let server = axum::serve(listener, app).with_graceful_shutdown(async move {
            loop {
                if *cancel_rx.borrow_and_update() {
                    break;
                }
                if cancel_rx.changed().await.is_err() {
                    break;
                }
            }
        });
        let _ = server.await;
    });

    let seq = NEXT_PROXY_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let id = format!("ai-proxy-{seq}");
    let listen_addr = format!("127.0.0.1:{local_port}");
    let has_orca = catalog.orca_ws_label.is_some()
        || catalog.allowed_tools.iter().any(|t| t.id == "orca");

    let handle = RemoteAiProxyHandle {
        id,
        ctun_id: ctun_id.to_string(),
        device_id: device_id.to_string(),
        listen_addr: listen_addr.clone(),
        local_port,
        openai_base_url: format!("http://{listen_addr}/v1"),
        anthropic_base_url: format!("http://{listen_addr}"),
        gemini_base_url: format!("http://{listen_addr}/v1beta"),
        orca_ws_url: has_orca.then(|| format!("ws://{listen_addr}/ws")),
        allowed_tools: catalog.allowed_tools,
    };

    Ok(ActiveRemoteAiProxy { handle, cancel_tx })
}

async fn proxy_ws(
    ws: WebSocketUpgrade,
    State(ctx): State<RemoteProxyCtx>,
    req_uri: axum::http::Uri,
) -> Response {
    let path = req_uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/ws");
    let url = format!("ws://127.0.0.1:{}{}", ctx.tunnel_port, path);
    let Ok(mut ws_req) = url.into_client_request() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": { "message": "Invalid WebSocket path" } })),
        )
            .into_response();
    };
    if let Ok(val) = ctx.gateway_token.parse() {
        ws_req.headers_mut().insert("x-aixnn-peer-token", val);
    }

    ws.on_upgrade(move |mut client_ws| async move {
        let Ok((mut upstream_ws, _)) = tokio_tungstenite::connect_async(ws_req).await else {
            let _ = client_ws.send(AxumWsMsg::Close(None)).await;
            return;
        };
        loop {
            tokio::select! {
                msg = client_ws.recv() => {
                    match msg {
                        Some(Ok(AxumWsMsg::Text(t))) => {
                            if upstream_ws.send(TungWsMsg::Text(t)).await.is_err() { break; }
                        }
                        Some(Ok(AxumWsMsg::Binary(b))) => {
                            if upstream_ws.send(TungWsMsg::Binary(b)).await.is_err() { break; }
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
                            if client_ws.send(AxumWsMsg::Text(t)).await.is_err() { break; }
                        }
                        Some(Ok(TungWsMsg::Binary(b))) => {
                            if client_ws.send(AxumWsMsg::Binary(b)).await.is_err() { break; }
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
    })
}

async fn proxy_http(State(ctx): State<RemoteProxyCtx>, req: Request) -> Response {
    let method = req.method().clone();
    let headers = req.headers().clone();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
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
    let url = format!("http://127.0.0.1:{}{}", ctx.tunnel_port, path_and_query);
    let mut builder = ctx
        .client
        .request(req_method, &url)
        .header("x-aixnn-peer-token", &ctx.gateway_token);
    for key in ["content-type", "anthropic-version", "x-aixnn-tool", "accept"] {
        if let Some(val) = headers.get(key).and_then(|v| v.to_str().ok()) {
            builder = builder.header(key, val);
        }
    }
    if !body_bytes.is_empty() {
        builder = builder.body(body_bytes.to_vec());
    }
    let upstream = match builder.send().await {
        Ok(r) => r,
        Err(err) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": { "message": format!("CTUN AI gateway unreachable: {err}") } })),
            )
                .into_response();
        }
    };
    let status = StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = upstream
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_string();
    let is_sse = content_type.to_ascii_lowercase().contains("text/event-stream");
    let body_stream = stream::unfold(Some(upstream), |state| async move {
        let mut resp = state?;
        match resp.chunk().await {
            Ok(Some(bytes)) => Some((Ok(bytes), Some(resp))),
            Ok(None) => None,
            Err(err) => Some((Err(std::io::Error::other(err.to_string())), None)),
        }
    });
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
