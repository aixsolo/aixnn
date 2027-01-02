//! Headless AI tool sharing loopback proxy (`aixnn-cli ai-proxy`).
//!
//! Connects to a host desktop running AIxNN over CTUN (`device.connect` with
//! `requested_tool: "ai_share"`), fetches the approved AI tool catalog (`ai-share-catalog-v1`),
//! and exposes a local loopback HTTP/SSE + WebSocket proxy on `127.0.0.1:18317`
//! (configurable via `--listen`) that injects `X-Aixnn-Peer-Token`.
//! This lets headless `grokbot`, `muse`, `orca`, `claude`, and `codex` sandboxes
//! consume host-shared AI tokens without ever storing raw upstream credentials.

use crate::ctun::{CtunConnection, CtunFrame, CtunStreamKind, GrantBinding};
use axum::{
    body::Body,
    extract::{Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::any,
    Router,
};
use futures_util::stream;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    net::SocketAddr,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
    task::JoinSet,
    time::timeout,
};

const MAX_CHUNK: usize = 32 * 1024;
const MAX_WIRE: usize = MAX_CHUNK * 4 + 2048;
const OPEN_TIMEOUT: Duration = Duration::from_secs(8);
const HUB_QUEUE: usize = 128;
const FLOW_QUEUE: usize = 16;
const CLOSED_FLOWS: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AiProxyOptions {
    pub device_id: String,
    pub listen: SocketAddr,
    pub credential: Option<String>,
    pub mode: String,
    pub json: bool,
    pub help: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteAllowedTool {
    pub id: String,
    pub name_zh: String,
    pub name_en: String,
    pub protocols: Vec<String>,
    pub token_limit: Option<u64>,
    pub used_tokens: u64,
    pub remaining_tokens: Option<u64>,
    pub reset_period: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteAiCatalog {
    pub gateway_label: String,
    pub orca_ws_label: Option<String>,
    pub gateway_token: String,
    pub host_device_id: String,
    pub allowed_tools: Vec<RemoteAllowedTool>,
}

/// Parses arguments for `aixnn-cli ai-proxy`.
pub fn parse_ai_proxy_options(args: &[String]) -> Result<AiProxyOptions, String> {
    let mut device_id: Option<String> = None;
    let mut listen: SocketAddr = "127.0.0.1:18317"
        .parse()
        .expect("default loopback listen addr");
    let mut credential: Option<String> = None;
    let mut mode = String::from("auto");
    let mut json = false;
    let mut help = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                help = true;
                return Ok(AiProxyOptions {
                    device_id: device_id.unwrap_or_default(),
                    listen,
                    credential,
                    mode,
                    json,
                    help,
                });
            }
            "--device" => {
                device_id = Some(
                    args.get(i + 1)
                        .ok_or("Missing value for --device")?
                        .trim()
                        .to_string(),
                );
                i += 2;
            }
            "--listen" => {
                let raw = args.get(i + 1).ok_or("Missing value for --listen")?;
                listen = raw
                    .parse::<SocketAddr>()
                    .map_err(|_| format!("Invalid --listen address `{raw}` (use 127.0.0.1:PORT)"))?;
                if !listen.ip().is_loopback() {
                    return Err("--listen must bind a loopback address (e.g. 127.0.0.1:18317)".into());
                }
                i += 2;
            }
            "--credential" | "--code" => {
                credential = Some(args.get(i + 1).ok_or("Missing value for --credential")?.clone());
                i += 2;
            }
            "--mode" => {
                mode = args.get(i + 1).ok_or("Missing value for --mode")?.clone();
                if !matches!(mode.as_str(), "auto" | "security_code" | "password" | "invitation") {
                    return Err(format!(
                        "Unsupported --mode `{mode}` (use auto|security_code|password|invitation)"
                    ));
                }
                i += 2;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            pos if !pos.starts_with('-') && device_id.is_none() => {
                device_id = Some(pos.trim().to_string());
                i += 1;
            }
            unknown => return Err(format!("Unknown ai-proxy option `{unknown}`")),
        }
    }

    let device_id = device_id
        .filter(|s| !s.is_empty())
        .ok_or("Usage: aixnn-cli ai-proxy --device <device_id> [--listen 127.0.0.1:18317]")?;

    Ok(AiProxyOptions {
        device_id,
        listen,
        credential,
        mode,
        json,
        help,
    })
}

/// Fetches the approved `RemoteAiCatalog` from the host over CTUN Control.
pub async fn fetch_remote_catalog(
    connection: &CtunConnection,
    binding: &GrantBinding,
) -> Result<RemoteAiCatalog, String> {
    connection
        .send(CtunFrame {
            kind: CtunStreamKind::Control,
            binding: binding.clone(),
            payload: b"ai-share-catalog-v1".to_vec(),
        })
        .await
        .map_err(|e| format!("Failed to request AI tool catalog: {e}"))?;

    let frame = timeout(OPEN_TIMEOUT, connection.recv_bound(binding))
        .await
        .map_err(|_| "Timed out waiting for host AI tool catalog".to_string())?
        .map_err(|e| format!("Failed receiving AI catalog: {e}"))?;

    if frame.kind != CtunStreamKind::Control {
        return Err("Unexpected stream kind in AI catalog response".into());
    }
    if frame.payload.starts_with(b"TOOL_ERR:") {
        let code = String::from_utf8_lossy(&frame.payload);
        return Err(format!("Host denied AI tool sharing ({code})"));
    }
    serde_json::from_slice::<RemoteAiCatalog>(&frame.payload)
        .map_err(|e| format!("Invalid AI catalog payload from host: {e}"))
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
    fn set_seq(&mut self, val: u64) {
        match self {
            Self::Open { seq, .. }
            | Self::Opened { seq, .. }
            | Self::Denied { seq, .. }
            | Self::Data { seq, .. }
            | Self::Close { seq, .. }
            | Self::HalfClose { seq, .. } => *seq = val,
        }
    }
}

struct Route {
    tx: mpsc::Sender<Wire>,
    expected: u64,
    pending: BTreeMap<u64, Wire>,
}

enum HubEvent {
    Frame(Wire),
    Done(String),
    ReaderClosed,
}

#[derive(Clone)]
struct ProxyCtx {
    tunnel_port: u16,
    gateway_token: String,
    client: reqwest::Client,
}

/// Runs the local AI loopback proxy until Ctrl+C or CTUN connection close.
pub async fn run_ai_proxy_bridge(
    connection: CtunConnection,
    binding: GrantBinding,
    catalog: RemoteAiCatalog,
    public_listener: TcpListener,
) -> Result<(), String> {
    let tunnel_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("Failed to bind internal tunnel bridge: {e}"))?;
    let tunnel_port = tunnel_listener
        .local_addr()
        .map_err(|e| e.to_string())?
        .port();

    let (stop_tx, mut stop_rx) = watch::channel(false);
    let hub_conn = connection.clone();
    let hub_bind = binding.clone();
    let label = catalog.gateway_label.clone();
    let hub_stop = stop_rx.clone();
    let hub_task = tokio::spawn(async move {
        run_client_tcp_forward_hub(hub_conn, hub_bind, tunnel_listener, label, hub_stop).await;
    });

    // Internal Axum HTTP/SSE proxy that adds `X-Aixnn-Peer-Token` for HTTP requests.
    let internal_http_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("Failed to bind internal HTTP bridge: {e}"))?;
    let internal_http_addr = internal_http_listener
        .local_addr()
        .map_err(|e| e.to_string())?;
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|e| e.to_string())?;
    let ctx = ProxyCtx {
        tunnel_port,
        gateway_token: catalog.gateway_token.clone(),
        client,
    };
    let app = Router::new().fallback(any(http_forward)).with_state(ctx);
    let mut http_stop = stop_rx.clone();
    let http_task = tokio::spawn(async move {
        let _ = axum::serve(internal_http_listener, app)
            .with_graceful_shutdown(async move {
                while !*http_stop.borrow_and_update() {
                    if http_stop.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
    });

    let gateway_token = catalog.gateway_token.clone();
    loop {
        tokio::select! {
            _ = connection.closed() => break,
            _ = tokio::signal::ctrl_c() => break,
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() { break; }
            }
            accepted = public_listener.accept() => {
                let Ok((mut client_stream, _)) = accepted else { break; };
                let token = gateway_token.clone();
                tokio::spawn(async move {
                    let mut peek = [0u8; 4096];
                    let n = match client_stream.peek(&mut peek).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    let head = String::from_utf8_lossy(&peek[..n]);
                    let lower = head.to_ascii_lowercase();
                    if lower.contains("upgrade: websocket") {
                        // Read full upgrade header, inject `X-Aixnn-Peer-Token`, and relay bidirectionally
                        // so Orca WS (`ws://127.0.0.1:18317/ws`) works on the same single port.
                        if let Ok(mut raw_req) = read_http_head(&mut client_stream).await {
                            if let Some(pos) = find_header_end(&raw_req) {
                                let injected = format!("X-Aixnn-Peer-Token: {token}\r\n");
                                raw_req.splice(pos..pos, injected.as_bytes().iter().copied());
                            }
                            if let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", tunnel_port)).await {
                                if upstream.write_all(&raw_req).await.is_ok() {
                                    let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut upstream).await;
                                }
                            }
                        }
                    } else if let Ok(mut upstream) = TcpStream::connect(internal_http_addr).await {
                        let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut upstream).await;
                    }
                });
            }
        }
    }

    let _ = stop_tx.send(true);
    hub_task.abort();
    http_task.abort();
    Ok(())
}

async fn http_forward(State(ctx): State<ProxyCtx>, req: Request) -> Response {
    let method = req.method().clone();
    let headers = req.headers().clone();
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
    let body = match axum::body::to_bytes(req.into_body(), 16 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, "Body too large").into_response(),
    };
    let req_method = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => return (StatusCode::METHOD_NOT_ALLOWED, "Unsupported method").into_response(),
    };
    let url = format!("http://127.0.0.1:{}{}", ctx.tunnel_port, path);
    let mut builder = ctx
        .client
        .request(req_method, &url)
        .header("x-aixnn-peer-token", &ctx.gateway_token);
    for key in ["content-type", "anthropic-version", "x-aixnn-tool", "accept"] {
        if let Some(val) = headers.get(key).and_then(|v| v.to_str().ok()) {
            builder = builder.header(key, val);
        }
    }
    if !body.is_empty() {
        builder = builder.body(body.to_vec());
    }
    let upstream = match builder.send().await {
        Ok(r) => r,
        Err(err) => return (StatusCode::BAD_GATEWAY, format!("Upstream error: {err}")).into_response(),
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
    let mut resp = Response::builder()
        .status(status)
        .header("content-type", content_type);
    if is_sse {
        resp = resp
            .header("cache-control", "no-cache, no-transform")
            .header("x-accel-buffering", "no");
    }
    resp.body(Body::from_stream(body_stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn run_client_tcp_forward_hub(
    connection: CtunConnection,
    binding: GrantBinding,
    listener: TcpListener,
    label: String,
    mut stop: watch::Receiver<bool>,
) {
    let (events_tx, mut events_rx) = mpsc::channel(HUB_QUEUE);
    let (out_tx, mut out_rx) = mpsc::channel::<Wire>(HUB_QUEUE);

    let reader_conn = connection.clone();
    let reader_bind = binding.clone();
    let reader_events = events_tx.clone();
    tokio::spawn(async move {
        loop {
            match reader_conn.recv_bound(&reader_bind).await {
                Ok(frame) if frame.kind == CtunStreamKind::TcpForward => {
                    if frame.payload.len() <= MAX_WIRE {
                        if let Ok(msg) = serde_json::from_slice::<Wire>(&frame.payload) {
                            if reader_events.send(HubEvent::Frame(msg)).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                Ok(_) => {}
                Err(_) => {
                    let _ = reader_events.send(HubEvent::ReaderClosed).await;
                    break;
                }
            }
        }
    });

    let writer_conn = connection.clone();
    let writer_bind = binding.clone();
    tokio::spawn(async move {
        let mut seqs: HashMap<String, u64> = HashMap::new();
        while let Some(mut msg) = out_rx.recv().await {
            let id = msg.id().to_owned();
            let seq = seqs.entry(id.clone()).or_insert(0);
            msg.set_seq(*seq);
            *seq += 1;
            let terminal = matches!(msg, Wire::Close { .. });
            if let Ok(payload) = serde_json::to_vec(&msg) {
                if payload.len() <= MAX_WIRE {
                    if writer_conn
                        .send(CtunFrame {
                            kind: CtunStreamKind::TcpForward,
                            binding: writer_bind.clone(),
                            payload,
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
            if terminal {
                seqs.remove(&id);
            }
        }
    });

    let mut routes: HashMap<String, Route> = HashMap::new();
    let mut closed: VecDeque<String> = VecDeque::new();
    let mut flows = JoinSet::new();

    loop {
        tokio::select! {
            _ = connection.closed() => break,
            _ = stop.changed() => {
                if *stop.borrow() { break; }
            }
            accepted = listener.accept() => {
                let Ok((client, _)) = accepted else { break; };
                if let Ok(id) = random_flow_id() {
                    let (tx, rx) = mpsc::channel(FLOW_QUEUE);
                    routes.insert(id.clone(), Route { tx, expected: 1, pending: BTreeMap::new() });
                    let out = out_tx.clone();
                    let done = events_tx.clone();
                    let target_label = label.clone();
                    flows.spawn(local_forward_flow(client, target_label, id, rx, out, done));
                }
            }
            _ = flows.join_next(), if !flows.is_empty() => {}
            ev = events_rx.recv() => match ev {
                Some(HubEvent::Frame(msg)) => {
                    let id = msg.id().to_owned();
                    if let Some(route) = routes.get_mut(&id) {
                        let seq = msg.seq();
                        if seq == route.expected {
                            if route.tx.send(msg).await.is_ok() {
                                route.expected += 1;
                                while let Some(next) = route.pending.remove(&route.expected) {
                                    if route.tx.send(next).await.is_err() { break; }
                                    route.expected += 1;
                                }
                            }
                        } else if seq > route.expected && route.pending.len() < FLOW_QUEUE {
                            route.pending.insert(seq, msg);
                        }
                    } else if !closed.iter().any(|c| c == &id) {
                        // Ignore late terminal frames for closed flows.
                    }
                }
                Some(HubEvent::Done(id)) => {
                    routes.remove(&id);
                    closed.push_back(id);
                    while closed.len() > CLOSED_FLOWS { closed.pop_front(); }
                }
                Some(HubEvent::ReaderClosed) | None => break,
            }
        }
    }
    flows.abort_all();
}

async fn local_forward_flow(
    mut client: TcpStream,
    label: String,
    id: String,
    mut rx: mpsc::Receiver<Wire>,
    out: mpsc::Sender<Wire>,
    done: mpsc::Sender<HubEvent>,
) {
    let mut opened = false;
    let res: Result<(), ()> = async {
        out.send(Wire::Open {
            flow_id: id.clone(),
            seq: 0,
            host: label,
            port: 0,
        })
        .await
        .map_err(|_| ())?;
        opened = true;
        match timeout(OPEN_TIMEOUT, rx.recv()).await.map_err(|_| ())?.ok_or(())? {
            Wire::Opened { .. } => {}
            _ => return Err(()),
        }
        let mut local_open = true;
        let mut remote_open = true;
        let mut buf = vec![0u8; MAX_CHUNK];
        while local_open || remote_open {
            tokio::select! {
                msg = rx.recv(), if remote_open => match msg {
                    Some(Wire::Data { bytes, .. }) => {
                        client.write_all(&bytes).await.map_err(|_| ())?;
                    }
                    Some(Wire::HalfClose { .. }) => {
                        let _ = client.shutdown().await;
                        remote_open = false;
                    }
                    Some(Wire::Close { .. }) | None => {
                        let _ = client.shutdown().await;
                        return Ok(());
                    }
                    _ => return Err(()),
                },
                read = client.read(&mut buf), if local_open => match read {
                    Ok(0) => {
                        local_open = false;
                        out.send(Wire::HalfClose { flow_id: id.clone(), seq: 0 })
                            .await
                            .map_err(|_| ())?;
                    }
                    Ok(n) => {
                        out.send(Wire::Data {
                            flow_id: id.clone(),
                            seq: 0,
                            bytes: buf[..n].to_vec(),
                        })
                        .await
                        .map_err(|_| ())?;
                    }
                    Err(_) => return Err(()),
                }
            }
        }
        Ok(())
    }
    .await;
    let _ = res;
    if opened {
        let _ = out.send(Wire::Close { flow_id: id.clone(), seq: 0 }).await;
    }
    let _ = done.send(HubEvent::Done(id)).await;
}

async fn read_http_head(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    loop {
        let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("EOF reading upgrade request".into());
        }
        buf.extend_from_slice(&chunk[..n]);
        if find_header_end(&buf).is_some() || buf.len() > 16384 {
            return Ok(buf);
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 2)
}

fn random_flow_id() -> Result<String, ()> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|_| ())?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ai_proxy_options_defaults_and_validation() {
        let opts = parse_ai_proxy_options(&[
            "--device".into(),
            "123456789012".into(),
        ])
        .unwrap();
        assert_eq!(opts.device_id, "123456789012");
        assert_eq!(opts.listen, "127.0.0.1:18317".parse::<SocketAddr>().unwrap());
        assert_eq!(opts.mode, "auto");

        // Rejects non-loopback bind addresses for security.
        assert!(parse_ai_proxy_options(&[
            "--device".into(),
            "123456789012".into(),
            "--listen".into(),
            "0.0.0.0:18317".into(),
        ])
        .is_err());
    }
}
