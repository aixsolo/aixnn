//! Offloaded MagicDNS zero-install TCP SSH Gateway and Browser WebSSH bridge
//! running on standalone `aixnn-opaque-relay` edge nodes.
//!
//! Design intent & security boundaries:
//! - Terminates external OpenSSH connections (`:2222`) and browser WebSSH WebSockets
//!   (`/v1/mdns-ssh/ws`) locally on the relay node so terminal/SSH streams never flow
//!   through the control plane.
//! - Authenticates every admission request and `/v1/internal/relay/events-ws` subscription
//!   to the control plane with HMAC-SHA256 using the relay's shared registration key.
//! - Registers a pending `(session_id, sha256(agent_ticket))` slot BEFORE invoking the
//!   control plane `/admit` API to eliminate races with fast target `agent-ws` callbacks.
//! - Target devices never transmit their persistent `install_proof` to relay nodes;
//!   relays authenticate target callbacks strictly via `session_id` + single-use `agent_ticket`.
//! - Rejects password auth and all TCP/UNIX/X11/agent forwarding channels unconditionally.

use axum::{
    extract::{
        ws::{Message as WsMessage, WebSocket, WebSocketUpgrade},
        ConnectInfo, State,
    },
    http::{header::ORIGIN, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use russh::{
    client,
    keys::{ssh_key::private::Ed25519Keypair, PrivateKey, PublicKeyOrCertificate},
    server::{self, Auth, ChannelOpenHandle, Config as SshServerConfig, Msg, Session, VerifiedPublicKey},
    Channel, ChannelId, ChannelMsg, ChannelOpenFailure, ChannelReadHalf, ChannelWriteHalf,
    Disconnect, MethodKind, MethodSet, Pty,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use crate::updater::{self, RELAY_VERSION};
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    path::PathBuf,
    sync::{atomic::AtomicBool, Arc},
    time::Duration as StdDuration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot, watch, Mutex, Semaphore},
    task::JoinHandle,
};
use tokio_tungstenite::{connect_async, tungstenite::client::IntoClientRequest, tungstenite::Message as ClientWsMessage};
use uuid::Uuid;

const MAX_RELAY_SSH_TOTAL: usize = 256;
const MAX_RELAY_SSH_PER_DEVICE: usize = 8;
const GATEWAY_HANDSHAKE_TIMEOUT: StdDuration = StdDuration::from_secs(30);
const GATEWAY_PAIR_TIMEOUT: StdDuration = StdDuration::from_secs(15);
const GATEWAY_CHANNEL_REPLY_TIMEOUT: StdDuration = StdDuration::from_secs(10);
const GATEWAY_BRIDGE_BUFFER_BYTES: usize = 64 * 1024;
const GATEWAY_INACTIVITY_TIMEOUT: StdDuration = StdDuration::from_secs(30 * 60);
const WEBSSH_AUTH_TIMEOUT: StdDuration = StdDuration::from_secs(10);
const WEBSSH_PAIR_TIMEOUT: StdDuration = StdDuration::from_secs(15);
const WEBSSH_IDLE_TIMEOUT: StdDuration = StdDuration::from_secs(30 * 60);
const AGENT_AUTH_TIMEOUT: StdDuration = StdDuration::from_secs(10);
const CONTROL_PLANE_TIMEOUT: StdDuration = StdDuration::from_secs(10);

#[derive(Clone, Debug)]
pub struct RelaySshConfig {
    pub control_plane_url: String,
    pub key_ref: String,
    pub node_id: Option<Uuid>,
    pub registration_key: [u8; 32],
    pub ssh_bind: Option<SocketAddr>,
    pub host_key_seed: [u8; 32],
    pub allowed_webssh_domain: String,
    pub state_dir: Option<PathBuf>,
    pub updater_pubkey_b64: String,
}

#[derive(Clone)]
pub struct RelaySshState {
    pub config: Arc<RelaySshConfig>,
    pub http: reqwest::Client,
    pub hub: RelaySshHub,
    pub started_at: DateTime<Utc>,
    pub update_in_progress: Arc<AtomicBool>,
    pub update_restart_tx: watch::Sender<bool>,
}

impl RelaySshState {
    pub fn new(config: RelaySshConfig) -> Result<(Self, watch::Receiver<bool>), String> {
        let http = reqwest::Client::builder()
            .timeout(CONTROL_PLANE_TIMEOUT)
            .build()
            .map_err(|err| format!("failed to construct HTTP client: {err}"))?;
        let (update_restart_tx, update_restart_rx) = watch::channel(false);
        Ok((
            Self {
                config: Arc::new(config),
                http,
                hub: RelaySshHub::default(),
                started_at: Utc::now(),
                update_in_progress: Arc::new(AtomicBool::new(false)),
                update_restart_tx,
            },
            update_restart_rx,
        ))
    }

    pub fn derived_events_ws_url(&self) -> Result<String, String> {
        let mut parsed = reqwest::Url::parse(self.config.control_plane_url.trim())
            .map_err(|err| format!("invalid AIXNN_CONTROL_PLANE_URL: {err}"))?;
        match parsed.scheme() {
            "https" => parsed.set_scheme("wss").map_err(|_| "invalid ws scheme")?,
            "http" => parsed.set_scheme("ws").map_err(|_| "invalid ws scheme")?,
            other => return Err(format!("unsupported control plane scheme: {other}")),
        }
        parsed.set_path("/v1/internal/relay/events-ws");
        parsed.set_query(None);
        parsed.set_fragment(None);
        Ok(parsed.to_string())
    }
}

/// Derives a deterministic 32-byte Ed25519 host key seed from `registration_key` when no
/// explicit seed is supplied so clients do not see changing host keys across restarts.
pub fn derive_host_key_seed(registration_key: &[u8; 32], override_seed: Option<[u8; 32]>) -> [u8; 32] {
    if let Some(seed) = override_seed {
        return seed;
    }
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(registration_key)
        .expect("32-byte key is valid for HMAC");
    mac.update(b"aixnn-relay-ssh-host-key-v1");
    mac.finalize().into_bytes().into()
}

pub fn valid_key_ref(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Generates HMAC-SHA256 authentication headers matching `backend::relay_registry::authenticate_relay_request`.
pub fn sign_relay_control_headers(
    key: &[u8; 32],
    key_ref: &str,
    node_id: Option<Uuid>,
    method: &str,
    path: &str,
    body: &[u8],
    ts: i64,
) -> Vec<(String, String)> {
    let body_hash = sha256_hex(body);
    let payload = format!("{ts}\n{method}\n{path}\n{body_hash}");
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("32-byte key is valid");
    mac.update(payload.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());

    let mut headers = vec![
        ("x-aixnn-relay-key-ref".to_owned(), key_ref.to_owned()),
        ("x-aixnn-relay-ts".to_owned(), ts.to_string()),
        ("x-aixnn-relay-sig".to_owned(), sig),
    ];
    if let Some(id) = node_id {
        headers.push(("x-aixnn-relay-node-id".to_owned(), id.to_string()));
    }
    headers
}

#[derive(Clone, Default)]
pub struct RelaySshHub {
    inner: Arc<Mutex<RelaySshHubState>>,
}

#[derive(Default)]
struct RelaySshHubState {
    pending: HashMap<Uuid, PendingRelaySession>,
    active: HashMap<Uuid, ActiveRelayHandle>,
    // 记录最近被吊销的 token，防止 HTTP /admit 与异步挂载元数据之间的亚毫秒窗口漏判。
    recently_revoked_tokens: VecDeque<(Uuid, tokio::time::Instant)>,
}

struct PendingRelaySession {
    ticket_hash: String,
    token_id: Option<Uuid>,
    device_id: Option<String>,
    tx: oneshot::Sender<WebSocket>,
}

struct ActiveRelayHandle {
    token_id: Option<Uuid>,
    device_id: String,
    cancel: watch::Sender<bool>,
}

pub struct PendingSessionGuard {
    hub: RelaySshHub,
    session_id: Uuid,
    armed: bool,
}

impl PendingSessionGuard {
    fn new(hub: RelaySshHub, session_id: Uuid) -> Self {
        Self {
            hub,
            session_id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingSessionGuard {
    fn drop(&mut self) {
        if self.armed {
            let hub = self.hub.clone();
            let session_id = self.session_id;
            tokio::spawn(async move {
                hub.remove_pending(session_id).await;
            });
        }
    }
}

pub struct ActiveSessionGuard {
    hub: RelaySshHub,
    session_id: Uuid,
}

impl Drop for ActiveSessionGuard {
    fn drop(&mut self) {
        let hub = self.hub.clone();
        let session_id = self.session_id;
        tokio::spawn(async move {
            hub.remove_active(session_id).await;
        });
    }
}

impl RelaySshHub {
    fn prune_recent_revocations(queue: &mut VecDeque<(Uuid, tokio::time::Instant)>) {
        let cutoff = tokio::time::Instant::now()
            .checked_sub(StdDuration::from_secs(60))
            .unwrap_or_else(tokio::time::Instant::now);
        while let Some((_, ts)) = queue.front() {
            if *ts < cutoff || queue.len() > 256 {
                queue.pop_front();
            } else {
                break;
            }
        }
    }

    /// Registers a pending session slot before notifying the control plane so early
    /// `agent-ws` connections from fast devices are never missed.
    pub async fn register_pending(
        &self,
        session_id: Uuid,
        ticket_hash: String,
    ) -> Result<oneshot::Receiver<WebSocket>, &'static str> {
        let mut guard = self.inner.lock().await;
        let total = guard.pending.len() + guard.active.len();
        if total >= MAX_RELAY_SSH_TOTAL {
            return Err("relay_ssh_capacity_reached");
        }
        let (tx, rx) = oneshot::channel();
        guard.pending.insert(
            session_id,
            PendingRelaySession {
                ticket_hash,
                token_id: None,
                device_id: None,
                tx,
            },
        );
        Ok(rx)
    }

    /// Binds admitted `token_id` and `device_id` onto an existing pending or active session
    /// and enforces per-device concurrency bounds and recent revocation checks.
    pub async fn attach_admission_metadata(
        &self,
        session_id: Uuid,
        token_id: Uuid,
        device_id: String,
    ) -> Result<(), &'static str> {
        let mut guard = self.inner.lock().await;
        Self::prune_recent_revocations(&mut guard.recently_revoked_tokens);
        if guard
            .recently_revoked_tokens
            .iter()
            .any(|(revoked_id, _)| *revoked_id == token_id)
        {
            guard.pending.remove(&session_id);
            if let Some(active) = guard.active.get(&session_id) {
                let _ = active.cancel.send(true);
            }
            return Err("token_revoked");
        }

        let existing_for_device = guard
            .pending
            .iter()
            .filter(|(id, entry)| **id != session_id && entry.device_id.as_deref() == Some(&device_id))
            .count()
            + guard
                .active
                .iter()
                .filter(|(id, entry)| **id != session_id && entry.device_id == device_id)
                .count();
        if existing_for_device >= MAX_RELAY_SSH_PER_DEVICE {
            guard.pending.remove(&session_id);
            if let Some(active) = guard.active.get(&session_id) {
                let _ = active.cancel.send(true);
            }
            return Err("device_session_limit_reached");
        }

        if let Some(pending) = guard.pending.get_mut(&session_id) {
            if let Some(bound_device) = pending.device_id.as_deref() {
                if bound_device != device_id {
                    guard.pending.remove(&session_id);
                    return Err("device_mismatch");
                }
            }
            pending.token_id = Some(token_id);
            pending.device_id = Some(device_id);
            return Ok(());
        }

        if let Some(active) = guard.active.get_mut(&session_id) {
            if active.device_id != device_id {
                let _ = active.cancel.send(true);
                return Err("device_mismatch");
            }
            active.token_id = Some(token_id);
            return Ok(());
        }

        Err("session_not_found")
    }

    pub async fn complete_pending(
        &self,
        session_id: Uuid,
        device_id: &str,
        ticket_hash: &str,
        agent_socket: WebSocket,
    ) -> Result<(), (WebSocket, &'static str)> {
        let mut guard = self.inner.lock().await;
        let Some(pending) = guard.pending.get(&session_id) else {
            return Err((agent_socket, "session_not_found"));
        };
        if !constant_time_eq_hex(&pending.ticket_hash, ticket_hash) {
            return Err((agent_socket, "ticket_mismatch"));
        }
        if let Some(expected_device) = pending.device_id.as_deref() {
            if expected_device != device_id {
                return Err((agent_socket, "device_mismatch"));
            }
        }
        let pending = guard
            .pending
            .remove(&session_id)
            .expect("pending checked before removal");
        let (cancel, _) = watch::channel(false);
        let handle = ActiveRelayHandle {
            token_id: pending.token_id,
            device_id: device_id.to_owned(),
            cancel,
        };
        if let Err(returned_socket) = pending.tx.send(agent_socket) {
            return Err((returned_socket, "client_disconnected"));
        }
        guard.active.insert(session_id, handle);
        Ok(())
    }

    pub async fn active_cancel_rx(&self, session_id: Uuid) -> Option<watch::Receiver<bool>> {
        self.inner
            .lock()
            .await
            .active
            .get(&session_id)
            .map(|entry| entry.cancel.subscribe())
    }

    pub async fn remove_pending(&self, session_id: Uuid) {
        self.inner.lock().await.pending.remove(&session_id);
    }

    pub async fn remove_active(&self, session_id: Uuid) {
        self.inner.lock().await.active.remove(&session_id);
    }

    pub async fn revoke_token(&self, token_id: Uuid) {
        let mut guard = self.inner.lock().await;
        Self::prune_recent_revocations(&mut guard.recently_revoked_tokens);
        guard
            .recently_revoked_tokens
            .push_back((token_id, tokio::time::Instant::now()));
        guard
            .pending
            .retain(|_, entry| entry.token_id != Some(token_id));
        let to_cancel: Vec<Uuid> = guard
            .active
            .iter()
            .filter(|(_, entry)| entry.token_id == Some(token_id))
            .map(|(id, _)| *id)
            .collect();
        for id in to_cancel {
            if let Some(entry) = guard.active.get(&id) {
                let _ = entry.cancel.send(true);
            }
        }
    }

    pub async fn revoke_device(&self, device_id: &str) {
        let mut guard = self.inner.lock().await;
        guard
            .pending
            .retain(|_, entry| entry.device_id.as_deref() != Some(device_id));
        let to_cancel: Vec<Uuid> = guard
            .active
            .iter()
            .filter(|(_, entry)| entry.device_id == device_id)
            .map(|(id, _)| *id)
            .collect();
        for id in to_cancel {
            if let Some(entry) = guard.active.get(&id) {
                let _ = entry.cancel.send(true);
            }
        }
    }
}

fn constant_time_eq_hex(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in a.bytes().zip(b.bytes()) {
        diff |= left ^ right;
    }
    diff == 0
}

fn generate_agent_ticket() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn normalize_raw_ssh_token(raw: &str) -> Option<String> {
    let clean = raw.trim().to_ascii_lowercase();
    if (16..=64).contains(&clean.len()) && clean.bytes().all(|b| b.is_ascii_alphanumeric()) {
        Some(clean)
    } else {
        None
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedGatewayUser {
    pub requested_username: Option<String>,
    pub raw_token: String,
}

pub fn parse_gateway_ssh_user(user: &str) -> Option<ParsedGatewayUser> {
    let trimmed = user.trim();
    if trimmed.is_empty() || trimmed.len() > 160 || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return None;
    }

    let (requested_username, token_segment) = if let Some((left, right)) = trimmed.split_once('+')
    {
        if left.is_empty() || right.is_empty() || right.contains('+') {
            return None;
        }
        if left.len() > 64
            || !left
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return None;
        }
        (Some(left.to_owned()), right)
    } else {
        (None, trimmed)
    };

    let raw_part = token_segment
        .strip_prefix("mdns-")
        .or_else(|| token_segment.strip_prefix("mdns_"))
        .or_else(|| token_segment.strip_prefix("MDNS-"))
        .or_else(|| token_segment.strip_prefix("MDNS_"))
        .unwrap_or(token_segment);
    let raw_token = normalize_raw_ssh_token(raw_part)?;

    Some(ParsedGatewayUser {
        requested_username,
        raw_token,
    })
}

/// Validates and extracts a WebSSH token from a browser `Origin` (or loopback test header).
pub fn extract_webssh_token_from_headers(headers: &HeaderMap, allowed_domain: &str) -> Option<String> {
    let origin = headers.get(ORIGIN)?.to_str().ok()?.trim();
    let parsed = reqwest::Url::parse(origin).ok()?;
    let host = parsed.host_str()?.trim_end_matches('.').to_ascii_lowercase();

    if parsed.scheme() == "https" {
        let suffix = format!(".{}", allowed_domain.trim_end_matches('.').to_ascii_lowercase());
        if !host.ends_with(&suffix) {
            return None;
        }
        let first_label = host.strip_suffix(&suffix)?;
        if first_label.contains('.') {
            return None;
        }
        let rest = first_label
            .strip_prefix("mdns-")
            .or_else(|| first_label.strip_prefix("mdns_"))?;
        return normalize_raw_ssh_token(rest);
    }

    // 仅允许本地回环集成测试使用 http://localhost 或 http://127.0.0.1 + 显式 Token 请求头。
    if parsed.scheme() == "http" && matches!(host.as_str(), "localhost" | "127.0.0.1") {
        if let Some(raw) = headers.get("x-aixnn-ssh-token").and_then(|v| v.to_str().ok()) {
            return normalize_raw_ssh_token(raw);
        }
    }

    None
}

#[derive(Deserialize)]
struct ControlPlaneAdmitSshResponse {
    token_id: Uuid,
    device_id: String,
    effective_username: String,
    expires_at: DateTime<Utc>,
}

#[derive(Deserialize)]
struct ControlPlaneAdmitWebSshResponse {
    token_id: Uuid,
    device_id: String,
    label: String,
    device_name: String,
    expires_at: DateTime<Utc>,
}

async fn post_control_plane_admit<T: serde::de::DeserializeOwned>(
    state: &RelaySshState,
    path: &str,
    payload: &Value,
) -> Result<T, (StatusCode, String)> {
    let body = serde_json::to_vec(payload)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "serialize failed".into()))?;
    let base = state.config.control_plane_url.trim_end_matches('/');
    let url = format!("{base}{path}");
    let ts = Utc::now().timestamp();
    let signed_headers = sign_relay_control_headers(
        &state.config.registration_key,
        &state.config.key_ref,
        state.config.node_id,
        "POST",
        path,
        &body,
        ts,
    );

    let mut req = state
        .http
        .post(&url)
        .header("content-type", "application/json")
        .body(body);
    for (name, val) in signed_headers {
        req = req.header(name, val);
    }

    let response = req
        .send()
        .await
        .map_err(|_| (StatusCode::BAD_GATEWAY, "Control plane unavailable".into()))?;
    let status = response.status();
    if !status.is_success() {
        let code = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
        let msg = response.text().await.unwrap_or_default();
        return Err((code, msg));
    }
    response
        .json::<T>()
        .await
        .map_err(|_| (StatusCode::BAD_GATEWAY, "Malformed control plane response".into()))
}

/// Maintains an authenticated outbound WebSocket subscription to the control plane
/// `/v1/internal/relay/events-ws` feed: reports `relay_hello` / `relay_update_status` upstream,
/// applies real-time token/device revocations, and executes signed `update_relay` triggers.
pub fn spawn_revocation_listener(state: RelaySshState) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut backoff = StdDuration::from_secs(1);
        loop {
            let Ok(ws_url) = state.derived_events_ws_url() else {
                tokio::time::sleep(StdDuration::from_secs(10)).await;
                continue;
            };
            let Ok(mut request) = ws_url.into_client_request() else {
                tokio::time::sleep(StdDuration::from_secs(10)).await;
                continue;
            };
            let ts = Utc::now().timestamp();
            let signed = sign_relay_control_headers(
                &state.config.registration_key,
                &state.config.key_ref,
                state.config.node_id,
                "GET",
                "/v1/internal/relay/events-ws",
                &[],
                ts,
            );
            for (name, val) in signed {
                if let (Ok(hn), Ok(hv)) = (
                    name.parse::<axum::http::HeaderName>(),
                    axum::http::HeaderValue::from_str(&val),
                ) {
                    request.headers_mut().insert(hn, hv);
                }
            }

            match connect_async(request).await {
                Ok((ws, _)) => {
                    backoff = StdDuration::from_secs(1);
                    let (mut ws_sink, mut ws_stream) = ws.split();
                    let (out_tx, mut out_rx) = mpsc::channel::<String>(64);

                    // 建连后立即上报本节点当前版本、架构、SSH 网关启用状态与自更新支持情况。
                    let hello = json!({
                        "type": "relay_hello",
                        "version": RELAY_VERSION,
                        "platform": updater::runtime_platform(),
                        "ssh_gateway_enabled": state.config.ssh_bind.is_some(),
                        "self_update_supported": state.config.state_dir.is_some(),
                        "started_at": state.started_at,
                    })
                    .to_string();
                    if ws_sink.send(ClientWsMessage::Text(hello)).await.is_err() {
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(StdDuration::from_secs(30));
                        continue;
                    }

                    loop {
                        tokio::select! {
                            biased;
                            outgoing = out_rx.recv() => match outgoing {
                                Some(msg) => {
                                    if ws_sink.send(ClientWsMessage::Text(msg)).await.is_err() {
                                        break;
                                    }
                                }
                                None => break,
                            },
                            frame = ws_stream.next() => match frame {
                                Some(Ok(ClientWsMessage::Text(text))) => {
                                    handle_control_plane_event(&state, &text, &out_tx).await;
                                }
                                Some(Ok(ClientWsMessage::Ping(payload))) => {
                                    if ws_sink.send(ClientWsMessage::Pong(payload)).await.is_err() {
                                        break;
                                    }
                                }
                                Some(Ok(ClientWsMessage::Close(_))) | Some(Err(_)) | None => break,
                                _ => {}
                            }
                        }
                    }
                }
                Err(_) => {}
            }

            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(StdDuration::from_secs(30));
        }
    })
}

async fn handle_control_plane_event(
    state: &RelaySshState,
    text: &str,
    out_tx: &mpsc::Sender<String>,
) {
    let Ok(parsed) = serde_json::from_str::<Value>(text) else {
        return;
    };
    match parsed.get("type").and_then(Value::as_str) {
        Some("revoke_token") => {
            if let Some(id) = parsed
                .get("token_id")
                .and_then(Value::as_str)
                .and_then(|raw| Uuid::parse_str(raw).ok())
            {
                state.hub.revoke_token(id).await;
            }
        }
        Some("revoke_device") => {
            if let Some(device_id) = parsed.get("device_id").and_then(Value::as_str) {
                state.hub.revoke_device(device_id).await;
            }
        }
        Some("update_relay") => {
            let Some(manifest_url) = parsed.get("manifest_url").and_then(Value::as_str) else {
                return;
            };
            let manifest_url = manifest_url.to_owned();
            let target_version = parsed
                .get("target_version")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let force = parsed
                .get("force")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let http = state.http.clone();
            let cp_url = state.config.control_plane_url.clone();
            let state_dir = state.config.state_dir.clone();
            let pubkey = state.config.updater_pubkey_b64.clone();
            let busy = state.update_in_progress.clone();
            let status_tx = out_tx.clone();
            let restart_tx = state.update_restart_tx.clone();
            tokio::spawn(async move {
                updater::perform_self_update(
                    http,
                    cp_url,
                    state_dir,
                    pubkey,
                    manifest_url,
                    target_version,
                    force,
                    busy,
                    status_tx,
                    restart_tx,
                )
                .await;
            });
        }
        _ => {}
    }
}

/// Starts the standalone Relay TCP SSH Gateway listener loop (`ssh [<user>+]<token>@<relay-host> -p 2222`).
pub async fn run_ssh_gateway(listener: TcpListener, state: RelaySshState) {
    let host_key = PrivateKey::from(Ed25519Keypair::from_seed(&state.config.host_key_seed));
    let mut config = SshServerConfig::default();
    config.server_id = russh::SshId::Standard("SSH-2.0-aixnn_relay_ssh_gateway".into());
    config.methods = MethodSet::from(&[MethodKind::None, MethodKind::PublicKey][..]);
    config.auth_rejection_time = StdDuration::from_millis(500);
    config.auth_rejection_time_initial = Some(StdDuration::from_millis(0));
    config.keys.push(host_key);
    config.inactivity_timeout = Some(GATEWAY_INACTIVITY_TIMEOUT);
    config.keepalive_interval = Some(StdDuration::from_secs(15));
    config.keepalive_max = 3;
    config.nodelay = true;
    let server_config = Arc::new(config);

    let permits = Arc::new(Semaphore::new(MAX_RELAY_SSH_TOTAL));
    loop {
        let Ok((stream, peer_addr)) = listener.accept().await else {
            continue;
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let cfg = server_config.clone();
        let conn_state = state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            serve_gateway_connection(stream, peer_addr, cfg, conn_state).await;
        });
    }
}

async fn serve_gateway_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    server_config: Arc<SshServerConfig>,
    state: RelaySshState,
) {
    let _ = stream.set_nodelay(true);
    let (auth_notify_tx, mut auth_notify_rx) =
        oneshot::channel::<(watch::Receiver<bool>, DateTime<Utc>)>();
    let handler = GatewayServerHandler::new(state, peer_addr, auth_notify_tx);
    let mut running = match server::run_stream(server_config, stream, handler).await {
        Ok(running) => running,
        Err(_) => return,
    };
    let outer_handle = running.handle();

    let handshake_deadline = tokio::time::sleep(GATEWAY_HANDSHAKE_TIMEOUT);
    tokio::pin!(handshake_deadline);

    let (mut cancel_rx, expires_at) = tokio::select! {
        biased;
        _ = &mut running => return,
        res = &mut auth_notify_rx => match res {
            Ok(pair) => pair,
            Err(_) => {
                let _ = outer_handle
                    .disconnect(Disconnect::ByApplication, "SSH authentication failed".into(), "en".into())
                    .await;
                let _ = tokio::time::timeout(StdDuration::from_secs(2), running).await;
                return;
            }
        },
        _ = &mut handshake_deadline => {
            let _ = outer_handle
                .disconnect(Disconnect::ByApplication, "SSH authentication timeout".into(), "en".into())
                .await;
            let _ = tokio::time::timeout(StdDuration::from_secs(2), running).await;
            return;
        }
    };

    let lifetime = (expires_at - Utc::now())
        .to_std()
        .unwrap_or_else(|_| StdDuration::from_secs(0));
    let expiry_sleep = tokio::time::sleep(lifetime);
    tokio::pin!(expiry_sleep);

    tokio::select! {
        biased;
        _ = &mut running => {}
        _ = wait_for_true(&mut cancel_rx) => {
            let _ = outer_handle
                .disconnect(Disconnect::ByApplication, "SSH authorization revoked".into(), "en".into())
                .await;
            let _ = tokio::time::timeout(StdDuration::from_secs(2), running).await;
        }
        _ = &mut expiry_sleep => {
            let _ = outer_handle
                .disconnect(Disconnect::ByApplication, "SSH token expired".into(), "en".into())
                .await;
            let _ = tokio::time::timeout(StdDuration::from_secs(2), running).await;
        }
    }
}

async fn wait_for_true(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

struct GatewayClientHandler;

impl client::Handler for GatewayClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

struct BridgedChannel {
    writer: ChannelWriteHalf<client::Msg>,
    pending_replies: Arc<Mutex<VecDeque<oneshot::Sender<bool>>>>,
    reader_task: JoinHandle<()>,
}

impl Drop for BridgedChannel {
    fn drop(&mut self) {
        self.reader_task.abort();
    }
}

struct AuthenticatedGatewaySession {
    client_handle: client::Handle<GatewayClientHandler>,
    _active_guard: ActiveSessionGuard,
    bridge_stop_tx: watch::Sender<bool>,
    bridge_task: JoinHandle<()>,
}

impl Drop for AuthenticatedGatewaySession {
    fn drop(&mut self) {
        let _ = self.bridge_stop_tx.send(true);
        self.bridge_task.abort();
    }
}

struct GatewayServerHandler {
    state: RelaySshState,
    peer_addr: SocketAddr,
    auth_notify_tx: Option<oneshot::Sender<(watch::Receiver<bool>, DateTime<Utc>)>>,
    session: Option<AuthenticatedGatewaySession>,
    channels: HashMap<ChannelId, BridgedChannel>,
}

impl GatewayServerHandler {
    fn new(
        state: RelaySshState,
        peer_addr: SocketAddr,
        auth_notify_tx: oneshot::Sender<(watch::Receiver<bool>, DateTime<Utc>)>,
    ) -> Self {
        Self {
            state,
            peer_addr,
            auth_notify_tx: Some(auth_notify_tx),
            session: None,
            channels: HashMap::new(),
        }
    }

    async fn authenticate_and_pair(&mut self, user: &str) -> Auth {
        if self.session.is_some() {
            return Auth::Accept;
        }
        if parse_gateway_ssh_user(user).is_none() {
            return Auth::reject();
        }

        let session_id = Uuid::new_v4();
        let agent_ticket = generate_agent_ticket();
        let ticket_hash = sha256_hex(agent_ticket.as_bytes());
        let Ok(pair_rx) = self
            .state
            .hub
            .register_pending(session_id, ticket_hash)
            .await
        else {
            return Auth::reject();
        };
        let mut pending_guard = PendingSessionGuard::new(self.state.hub.clone(), session_id);

        let Ok(admitted) = post_control_plane_admit::<ControlPlaneAdmitSshResponse>(
            &self.state,
            "/v1/internal/relay/ssh-gateway/admit",
            &json!({
                "session_id": session_id,
                "agent_ticket": agent_ticket,
                "ssh_user": user,
                "peer_ip": self.peer_addr.ip().to_string(),
            }),
        )
        .await
        else {
            return Auth::reject();
        };

        if self
            .state
            .hub
            .attach_admission_metadata(session_id, admitted.token_id, admitted.device_id.clone())
            .await
            .is_err()
        {
            return Auth::reject();
        }

        let agent_socket = match tokio::time::timeout(GATEWAY_PAIR_TIMEOUT, pair_rx).await {
            Ok(Ok(socket)) => {
                pending_guard.disarm();
                socket
            }
            _ => return Auth::reject(),
        };
        let active_guard = ActiveSessionGuard {
            hub: self.state.hub.clone(),
            session_id,
        };
        let Some(cancel_rx) = self.state.hub.active_cancel_rx(session_id).await else {
            return Auth::reject();
        };

        let (client_io, bridge_io) = tokio::io::duplex(GATEWAY_BRIDGE_BUFFER_BYTES);
        let (bridge_stop_tx, bridge_stop_rx) = watch::channel(false);
        let bridge_task = tokio::spawn(pump_agent_ws_to_duplex(
            agent_socket,
            bridge_io,
            cancel_rx.clone(),
            bridge_stop_rx,
            admitted.expires_at,
        ));

        let mut client_cfg = client::Config::default();
        client_cfg.inactivity_timeout = Some(GATEWAY_INACTIVITY_TIMEOUT);
        client_cfg.nodelay = true;
        let Ok(mut client_handle) =
            client::connect_stream(Arc::new(client_cfg), client_io, GatewayClientHandler).await
        else {
            bridge_task.abort();
            return Auth::reject();
        };

        match client_handle
            .authenticate_none(&admitted.effective_username)
            .await
        {
            Ok(result) if result.success() => {}
            _ => {
                let _ = client_handle
                    .disconnect(Disconnect::ByApplication, "", "")
                    .await;
                bridge_task.abort();
                return Auth::reject();
            }
        }

        if let Some(notify) = self.auth_notify_tx.take() {
            let _ = notify.send((cancel_rx, admitted.expires_at));
        }
        self.session = Some(AuthenticatedGatewaySession {
            client_handle,
            _active_guard: active_guard,
            bridge_stop_tx,
            bridge_task,
        });
        Auth::Accept
    }

    async fn await_channel_reply(
        rx: oneshot::Receiver<bool>,
        outer_id: ChannelId,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        let ok = tokio::time::timeout(GATEWAY_CHANNEL_REPLY_TIMEOUT, rx)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(false);
        if ok {
            session.channel_success(outer_id)?;
        } else {
            session.channel_failure(outer_id)?;
        }
        Ok(())
    }
}

async fn pump_agent_ws_to_duplex(
    mut ws: WebSocket,
    duplex: tokio::io::DuplexStream,
    mut cancel_rx: watch::Receiver<bool>,
    mut stop_rx: watch::Receiver<bool>,
    expires_at: DateTime<Utc>,
) {
    let (mut duplex_read, mut duplex_write) = tokio::io::split(duplex);
    let lifetime = (expires_at - Utc::now())
        .to_std()
        .unwrap_or_else(|_| StdDuration::from_secs(0));
    let expiry_sleep = tokio::time::sleep(lifetime);
    tokio::pin!(expiry_sleep);

    let mut buf = vec![0u8; 16 * 1024];
    loop {
        if *cancel_rx.borrow() || *stop_rx.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    break;
                }
            }
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            _ = &mut expiry_sleep => break,
            read_res = duplex_read.read(&mut buf) => match read_res {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if ws.send(WsMessage::Binary(buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            },
            frame = ws.next() => match frame {
                Some(Ok(WsMessage::Binary(data))) => {
                    if duplex_write.write_all(&data).await.is_err() {
                        break;
                    }
                }
                Some(Ok(WsMessage::Ping(payload))) => {
                    let _ = ws.send(WsMessage::Pong(payload)).await;
                }
                Some(Ok(WsMessage::Pong(_))) | Some(Ok(WsMessage::Text(_))) => {}
                Some(Ok(WsMessage::Close(_))) | Some(Err(_)) | None => break,
            }
        }
    }
    let _ = duplex_write.shutdown().await;
    let _ = ws.send(WsMessage::Close(None)).await;
}

async fn pump_inner_channel_to_outer(
    mut read_half: ChannelReadHalf,
    outer_handle: server::Handle,
    outer_id: ChannelId,
    pending_replies: Arc<Mutex<VecDeque<oneshot::Sender<bool>>>>,
) {
    while let Some(msg) = read_half.wait().await {
        match msg {
            ChannelMsg::Data { data } => {
                if outer_handle.data(outer_id, data).await.is_err() {
                    break;
                }
            }
            ChannelMsg::ExtendedData { data, ext } => {
                if outer_handle.extended_data(outer_id, ext, data).await.is_err() {
                    break;
                }
            }
            ChannelMsg::Success => {
                if let Some(tx) = pending_replies.lock().await.pop_front() {
                    let _ = tx.send(true);
                }
            }
            ChannelMsg::Failure => {
                if let Some(tx) = pending_replies.lock().await.pop_front() {
                    let _ = tx.send(false);
                }
            }
            ChannelMsg::ExitStatus { exit_status } => {
                let _ = outer_handle.exit_status_request(outer_id, exit_status).await;
            }
            ChannelMsg::ExitSignal {
                signal_name,
                core_dumped,
                error_message,
                lang_tag,
            } => {
                let _ = outer_handle
                    .exit_signal_request(outer_id, signal_name, core_dumped, error_message, lang_tag)
                    .await;
            }
            ChannelMsg::Eof => {
                let _ = outer_handle.eof(outer_id).await;
            }
            ChannelMsg::Close => {
                let _ = outer_handle.close(outer_id).await;
                break;
            }
            _ => {}
        }
    }
    let mut pending = pending_replies.lock().await;
    while let Some(tx) = pending.pop_front() {
        let _ = tx.send(false);
    }
    let _ = outer_handle.close(outer_id).await;
}

impl server::Handler for GatewayServerHandler {
    type Error = russh::Error;

    async fn auth_none(&mut self, user: &str) -> Result<Auth, Self::Error> {
        Ok(self.authenticate_and_pair(user).await)
    }

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::reject())
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        _offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        if parse_gateway_ssh_user(user).is_some() {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        _key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(self.authenticate_and_pair(user).await)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(auth_session) = self.session.as_ref() else {
            reply.reject(ChannelOpenFailure::AdministrativelyProhibited).await;
            return Ok(());
        };
        let Ok(inner_channel) = auth_session.client_handle.channel_open_session().await else {
            reply.reject(ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        };
        let outer_id = channel.id();
        let outer_handle = session.handle();
        let (read_half, write_half) = inner_channel.split();
        let pending_replies = Arc::new(Mutex::new(VecDeque::new()));
        let reader_task = tokio::spawn(pump_inner_channel_to_outer(
            read_half,
            outer_handle,
            outer_id,
            pending_replies.clone(),
        ));
        reply.accept().await;
        self.channels.insert(
            outer_id,
            BridgedChannel {
                writer: write_half,
                pending_replies,
                reader_task,
            },
        );
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        _channel: Channel<Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.reject(ChannelOpenFailure::AdministrativelyProhibited).await;
        Ok(())
    }

    async fn channel_open_direct_streamlocal(
        &mut self,
        _channel: Channel<Msg>,
        _socket_path: &str,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.reject(ChannelOpenFailure::AdministrativelyProhibited).await;
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        _address: &str,
        _port: &mut u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(bridged) = self.channels.get(&channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        let (tx, rx) = oneshot::channel();
        bridged.pending_replies.lock().await.push_back(tx);
        if bridged
            .writer
            .request_pty(true, term, col_width, row_height, pix_width, pix_height, modes)
            .await
            .is_err()
        {
            let _ = bridged.pending_replies.lock().await.pop_back();
            session.channel_failure(channel)?;
            return Ok(());
        }
        Self::await_channel_reply(rx, channel, session).await
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(bridged) = self.channels.get(&channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        let (tx, rx) = oneshot::channel();
        bridged.pending_replies.lock().await.push_back(tx);
        if bridged
            .writer
            .set_env(true, variable_name, variable_value)
            .await
            .is_err()
        {
            let _ = bridged.pending_replies.lock().await.pop_back();
            session.channel_failure(channel)?;
            return Ok(());
        }
        Self::await_channel_reply(rx, channel, session).await
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(bridged) = self.channels.get(&channel) {
            let _ = bridged
                .writer
                .window_change(col_width, row_height, pix_width, pix_height)
                .await;
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(bridged) = self.channels.get(&channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        let (tx, rx) = oneshot::channel();
        bridged.pending_replies.lock().await.push_back(tx);
        if bridged.writer.request_shell(true).await.is_err() {
            let _ = bridged.pending_replies.lock().await.pop_back();
            session.channel_failure(channel)?;
            return Ok(());
        }
        Self::await_channel_reply(rx, channel, session).await
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(bridged) = self.channels.get(&channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        let (tx, rx) = oneshot::channel();
        bridged.pending_replies.lock().await.push_back(tx);
        if bridged.writer.exec(true, data.to_vec()).await.is_err() {
            let _ = bridged.pending_replies.lock().await.pop_back();
            session.channel_failure(channel)?;
            return Ok(());
        }
        Self::await_channel_reply(rx, channel, session).await
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(bridged) = self.channels.get(&channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        let (tx, rx) = oneshot::channel();
        bridged.pending_replies.lock().await.push_back(tx);
        if bridged.writer.request_subsystem(true, name).await.is_err() {
            let _ = bridged.pending_replies.lock().await.pop_back();
            session.channel_failure(channel)?;
            return Ok(());
        }
        Self::await_channel_reply(rx, channel, session).await
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(bridged) = self.channels.get(&channel) {
            let _ = bridged.writer.data_bytes(data.to_vec()).await;
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(bridged) = self.channels.get(&channel) {
            let _ = bridged.writer.eof().await;
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(bridged) = self.channels.remove(&channel) {
            let _ = bridged.writer.close().await;
        }
        Ok(())
    }
}

/// Target device outbound pairing WebSocket (`/v1/mdns-ssh/agent-ws`) served on the relay.
/// Native-only: rejects any request carrying an `Origin` header (`403`).
pub async fn agent_ws(
    State(state): State<RelaySshState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if headers.contains_key(ORIGIN) {
        return StatusCode::FORBIDDEN.into_response();
    }
    ws.max_frame_size(64 * 1024)
        .max_message_size(64 * 1024)
        .on_upgrade(move |socket| handle_agent_socket(state, socket))
}

#[derive(Deserialize)]
struct AgentAuthMessage {
    #[serde(rename = "type")]
    kind: String,
    device_id: String,
    session_id: Uuid,
    agent_ticket: String,
}

async fn handle_agent_socket(state: RelaySshState, mut socket: WebSocket) {
    let first = match tokio::time::timeout(AGENT_AUTH_TIMEOUT, socket.next()).await {
        Ok(Some(Ok(WsMessage::Text(text)))) => text,
        _ => {
            let _ = socket.send(WsMessage::Close(None)).await;
            return;
        }
    };
    let Ok(auth): Result<AgentAuthMessage, _> = serde_json::from_str(&first) else {
        let _ = socket.send(WsMessage::Close(None)).await;
        return;
    };
    let dev = auth.device_id.trim();
    if auth.kind != "authenticate_webssh_agent"
        || dev.len() != 12
        || !dev.bytes().all(|b| b.is_ascii_digit())
        || !(16..=256).contains(&auth.agent_ticket.len())
    {
        let _ = socket.send(WsMessage::Close(None)).await;
        return;
    }

    let ticket_hash = sha256_hex(auth.agent_ticket.as_bytes());
    if let Err((mut returned, _)) = state
        .hub
        .complete_pending(auth.session_id, dev, &ticket_hash, socket)
        .await
    {
        let _ = returned.send(WsMessage::Close(None)).await;
    }
}

/// Browser WebSSH entry point (`/v1/mdns-ssh/ws`) served on the relay.
pub async fn browser_ws(
    State(state): State<RelaySshState>,
    ConnectInfo(source): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(raw_token) =
        extract_webssh_token_from_headers(&headers, &state.config.allowed_webssh_domain)
    else {
        return StatusCode::FORBIDDEN.into_response();
    };
    ws.max_frame_size(64 * 1024)
        .max_message_size(64 * 1024)
        .on_upgrade(move |socket| handle_browser_socket(state, socket, raw_token, source))
}

#[derive(Deserialize)]
struct BrowserAuthMessage {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    cols: Option<u16>,
    #[serde(default)]
    rows: Option<u16>,
}

async fn send_ws_error(socket: &mut WebSocket, code: &str, message: &str) {
    let payload = json!({
        "type": "error",
        "code": code,
        "message": message,
    })
    .to_string();
    let _ = socket.send(WsMessage::Text(payload)).await;
    let _ = socket.send(WsMessage::Close(None)).await;
}

async fn handle_browser_socket(
    state: RelaySshState,
    mut browser: WebSocket,
    raw_token: String,
    source: SocketAddr,
) {
    let first = match tokio::time::timeout(WEBSSH_AUTH_TIMEOUT, browser.next()).await {
        Ok(Some(Ok(WsMessage::Text(text)))) => text,
        _ => {
            send_ws_error(&mut browser, "auth_timeout", "WebSSH handshake timed out").await;
            return;
        }
    };
    let Ok(auth): Result<BrowserAuthMessage, _> = serde_json::from_str(&first) else {
        send_ws_error(&mut browser, "invalid_request", "Malformed WebSSH auth frame").await;
        return;
    };
    if auth.kind != "auth" {
        send_ws_error(&mut browser, "invalid_request", "Expected auth frame").await;
        return;
    }

    let cols = auth.cols.unwrap_or(120).clamp(2, 500);
    let rows = auth.rows.unwrap_or(36).clamp(2, 500);
    let session_id = Uuid::new_v4();
    let agent_ticket = generate_agent_ticket();
    let ticket_hash = sha256_hex(agent_ticket.as_bytes());

    let pair_rx = match state.hub.register_pending(session_id, ticket_hash).await {
        Ok(rx) => rx,
        Err(code) => {
            send_ws_error(&mut browser, code, "WebSSH session limit reached").await;
            return;
        }
    };
    let mut pending_guard = PendingSessionGuard::new(state.hub.clone(), session_id);

    let admitted = match post_control_plane_admit::<ControlPlaneAdmitWebSshResponse>(
        &state,
        "/v1/internal/relay/webssh/admit",
        &json!({
            "session_id": session_id,
            "agent_ticket": agent_ticket,
            "raw_token": raw_token,
            "username": auth.username.trim(),
            "cols": cols,
            "rows": rows,
            "peer_ip": source.ip().to_string(),
        }),
    )
    .await
    {
        Ok(res) => res,
        Err((status, _)) => {
            let (code, msg) = match status {
                StatusCode::TOO_MANY_REQUESTS => ("rate_limited", "Too many WebSSH attempts"),
                StatusCode::FORBIDDEN => ("invalid_username", "Username does not match token policy"),
                StatusCode::CONFLICT => ("device_offline", "Target device is offline"),
                StatusCode::UNAUTHORIZED => ("unauthorized", "SSH token is invalid, expired, or revoked"),
                _ => ("upstream_error", "WebSSH admission failed"),
            };
            send_ws_error(&mut browser, code, msg).await;
            return;
        }
    };

    if let Err(code) = state
        .hub
        .attach_admission_metadata(session_id, admitted.token_id, admitted.device_id.clone())
        .await
    {
        send_ws_error(&mut browser, code, "WebSSH session rejected").await;
        return;
    }

    let mut agent = match tokio::time::timeout(WEBSSH_PAIR_TIMEOUT, pair_rx).await {
        Ok(Ok(agent)) => {
            pending_guard.disarm();
            agent
        }
        _ => {
            send_ws_error(
                &mut browser,
                "agent_timeout",
                "Target device did not open WebSSH channel in time",
            )
            .await;
            return;
        }
    };
    let _active_guard = ActiveSessionGuard {
        hub: state.hub.clone(),
        session_id,
    };
    let Some(mut cancel_rx) = state.hub.active_cancel_rx(session_id).await else {
        send_ws_error(&mut browser, "revoked", "WebSSH session cancelled").await;
        return;
    };

    let ready_payload = json!({
        "type": "ready",
        "label": admitted.label,
        "device_name": admitted.device_name,
        "expires_at": admitted.expires_at,
    })
    .to_string();
    if browser.send(WsMessage::Text(ready_payload)).await.is_err() {
        let _ = agent.send(WsMessage::Close(None)).await;
        return;
    }

    let lifetime = (admitted.expires_at - Utc::now())
        .to_std()
        .unwrap_or_else(|_| StdDuration::from_secs(0));
    let expiry_sleep = tokio::time::sleep(lifetime);
    tokio::pin!(expiry_sleep);

    let idle_sleep = tokio::time::sleep(WEBSSH_IDLE_TIMEOUT);
    tokio::pin!(idle_sleep);

    if *cancel_rx.borrow() {
        send_ws_error(&mut browser, "revoked", "SSH access token revoked").await;
        let _ = agent.send(WsMessage::Close(None)).await;
        return;
    }

    loop {
        tokio::select! {
            biased;
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    send_ws_error(&mut browser, "revoked", "SSH access token revoked").await;
                    let _ = agent.send(WsMessage::Close(None)).await;
                    break;
                }
            }
            _ = &mut expiry_sleep => {
                send_ws_error(&mut browser, "expired", "SSH access token expired").await;
                let _ = agent.send(WsMessage::Close(None)).await;
                break;
            }
            _ = &mut idle_sleep => {
                send_ws_error(&mut browser, "idle_timeout", "WebSSH session timed out due to inactivity").await;
                let _ = agent.send(WsMessage::Close(None)).await;
                break;
            }
            frame = browser.next() => match frame {
                Some(Ok(WsMessage::Binary(data))) => {
                    idle_sleep.as_mut().reset(tokio::time::Instant::now() + WEBSSH_IDLE_TIMEOUT);
                    if agent.send(WsMessage::Binary(data)).await.is_err() {
                        break;
                    }
                }
                Some(Ok(WsMessage::Text(text))) => {
                    idle_sleep.as_mut().reset(tokio::time::Instant::now() + WEBSSH_IDLE_TIMEOUT);
                    if let Some(control) = sanitize_browser_control_frame(&text) {
                        if agent.send(WsMessage::Text(control)).await.is_err() {
                            break;
                        }
                    }
                }
                Some(Ok(WsMessage::Ping(payload))) => {
                    let _ = browser.send(WsMessage::Pong(payload)).await;
                }
                Some(Ok(WsMessage::Pong(_))) => {}
                Some(Ok(WsMessage::Close(_))) | Some(Err(_)) | None => {
                    let _ = agent.send(WsMessage::Close(None)).await;
                    break;
                }
            },
            frame = agent.next() => match frame {
                Some(Ok(WsMessage::Binary(data))) => {
                    idle_sleep.as_mut().reset(tokio::time::Instant::now() + WEBSSH_IDLE_TIMEOUT);
                    if browser.send(WsMessage::Binary(data)).await.is_err() {
                        break;
                    }
                }
                Some(Ok(WsMessage::Text(text))) => {
                    if let Some(event) = sanitize_agent_event_frame(&text) {
                        if browser.send(WsMessage::Text(event)).await.is_err() {
                            break;
                        }
                    }
                }
                Some(Ok(WsMessage::Ping(payload))) => {
                    let _ = agent.send(WsMessage::Pong(payload)).await;
                }
                Some(Ok(WsMessage::Pong(_))) => {}
                Some(Ok(WsMessage::Close(_))) | Some(Err(_)) | None => {
                    let _ = browser.send(WsMessage::Close(None)).await;
                    break;
                }
            }
        }
    }
}

fn sanitize_browser_control_frame(text: &str) -> Option<String> {
    if text.len() > 256 {
        return None;
    }
    let parsed: Value = serde_json::from_str(text).ok()?;
    match parsed.get("type").and_then(Value::as_str)? {
        "resize" => {
            let cols = parsed.get("cols")?.as_u64()?.clamp(2, 500) as u16;
            let rows = parsed.get("rows")?.as_u64()?.clamp(2, 500) as u16;
            Some(json!({ "type": "resize", "cols": cols, "rows": rows }).to_string())
        }
        "ping" => Some(json!({ "type": "ping" }).to_string()),
        _ => None,
    }
}

fn sanitize_agent_event_frame(text: &str) -> Option<String> {
    if text.len() > 512 {
        return None;
    }
    let parsed: Value = serde_json::from_str(text).ok()?;
    match parsed.get("type").and_then(Value::as_str)? {
        "exit" => {
            let code = parsed.get("code").and_then(Value::as_u64);
            Some(json!({ "type": "exit", "code": code }).to_string())
        }
        "error" => {
            let message = parsed
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Remote terminal error")
                .chars()
                .take(200)
                .collect::<String>();
            Some(json!({ "type": "error", "code": "agent_error", "message": message }).to_string())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_gateway_users_and_webssh_origins() {
        let tok = "abcdef1234567890abcdef1234567890";
        assert_eq!(
            parse_gateway_ssh_user(&format!("ops+{tok}")),
            Some(ParsedGatewayUser {
                requested_username: Some("ops".into()),
                raw_token: tok.into(),
            })
        );
        assert!(parse_gateway_ssh_user("bad user+1234567890abcdef").is_none());

        let mut headers = HeaderMap::new();
        headers.insert(ORIGIN, format!("https://mdns-{tok}.aixnn.com").parse().unwrap());
        assert_eq!(
            extract_webssh_token_from_headers(&headers, "aixnn.com").as_deref(),
            Some(tok)
        );

        headers.insert(ORIGIN, "https://evil.example.com".parse().unwrap());
        assert_eq!(extract_webssh_token_from_headers(&headers, "aixnn.com"), None);

        headers.insert(ORIGIN, format!("https://foo.mdns-{tok}.aixnn.com").parse().unwrap());
        assert_eq!(extract_webssh_token_from_headers(&headers, "aixnn.com"), None);
    }

    #[tokio::test]
    async fn relay_hub_handles_pending_completion_and_live_revocation() {
        let hub = RelaySshHub::default();
        let session_id = Uuid::new_v4();
        let token_id = Uuid::new_v4();
        let _rx = hub
            .register_pending(session_id, sha256_hex(b"secret-ticket"))
            .await
            .unwrap();
        hub.attach_admission_metadata(session_id, token_id, "000123456789".into())
            .await
            .unwrap();

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let active_id = Uuid::new_v4();
        hub.inner.lock().await.active.insert(
            active_id,
            ActiveRelayHandle {
                token_id: Some(token_id),
                device_id: "000123456789".into(),
                cancel: cancel_tx,
            },
        );

        hub.revoke_token(token_id).await;
        assert!(*cancel_rx.borrow());
        // 被吊销后的 pending 会话同步清理，新连接挂载同一 token_id 也立即拒绝。
        let race_id = Uuid::new_v4();
        let _race_rx = hub.register_pending(race_id, "h2".into()).await.unwrap();
        assert_eq!(
            hub.attach_admission_metadata(race_id, token_id, "000123456789".into())
                .await
                .unwrap_err(),
            "token_revoked"
        );
    }

    #[tokio::test]
    async fn end_to_end_webssh_relay_admits_pairs_and_revokes_without_install_proof() {
        use axum::{routing::{get, post}, Json, Router};
        use tokio::sync::broadcast;

        let key = [55u8; 32];
        let key_ref = "tokyo-edge";
        let device_id = "000123456789";
        let token_id = Uuid::new_v4();
        let raw_token = "abcdef1234567890abcdef1234567890";

        let (rev_tx, _) = broadcast::channel::<String>(16);
        let (offer_tx, mut offer_rx) = tokio::sync::mpsc::channel::<Value>(4);

        #[derive(Clone)]
        struct MockCp {
            key: [u8; 32],
            key_ref: String,
            device_id: String,
            token_id: Uuid,
            rev_tx: broadcast::Sender<String>,
            offer_tx: tokio::sync::mpsc::Sender<Value>,
        }

        let cp_state = MockCp {
            key,
            key_ref: key_ref.into(),
            device_id: device_id.into(),
            token_id,
            rev_tx: rev_tx.clone(),
            offer_tx,
        };

        let cp_app = Router::new()
            .route(
                "/v1/internal/relay/webssh/admit",
                post(|State(cp): State<MockCp>, headers: HeaderMap, body: axum::body::Bytes| async move {
                    let ts: i64 = headers["x-aixnn-relay-ts"].to_str().unwrap().parse().unwrap();
                    let expected = sign_relay_control_headers(
                        &cp.key,
                        &cp.key_ref,
                        None,
                        "POST",
                        "/v1/internal/relay/webssh/admit",
                        &body,
                        ts,
                    );
                    assert_eq!(headers["x-aixnn-relay-sig"].to_str().unwrap(), expected[2].1);
                    let req: Value = serde_json::from_slice(&body).unwrap();
                    let _ = cp.offer_tx.send(json!({
                        "session_id": req["session_id"],
                        "agent_ticket": req["agent_ticket"],
                    })).await;
                    Json(json!({
                        "token_id": cp.token_id,
                        "device_id": cp.device_id,
                        "label": "Test",
                        "device_name": "Box",
                        "expires_at": Utc::now() + chrono::Duration::minutes(5),
                    }))
                }),
            )
            .route(
                "/v1/internal/relay/events-ws",
                get(|State(cp): State<MockCp>, ws: WebSocketUpgrade| async move {
                    let mut rx = cp.rev_tx.subscribe();
                    ws.on_upgrade(move |mut sock| async move {
                        while let Ok(msg) = rx.recv().await {
                            if sock.send(WsMessage::Text(msg)).await.is_err() {
                                break;
                            }
                        }
                    })
                }),
            )
            .with_state(cp_state);

        let cp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cp_addr = cp_listener.local_addr().unwrap();
        let cp_srv = tokio::spawn(async move {
            axum::serve(cp_listener, cp_app).await.unwrap();
        });

        let (relay_state, _restart_rx) = RelaySshState::new(RelaySshConfig {
            control_plane_url: format!("http://{cp_addr}"),
            key_ref: key_ref.into(),
            node_id: None,
            registration_key: key,
            ssh_bind: None,
            host_key_seed: derive_host_key_seed(&key, None),
            allowed_webssh_domain: "aixnn.com".into(),
            state_dir: None,
            updater_pubkey_b64: updater::DEFAULT_UPDATER_PUBKEY_B64.into(),
        })
        .unwrap();
        let rev_task = spawn_revocation_listener(relay_state.clone());

        let relay_app = Router::new()
            .route("/v1/mdns-ssh/agent-ws", get(agent_ws))
            .route("/v1/mdns-ssh/ws", get(browser_ws))
            .with_state(relay_state);
        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_listener.local_addr().unwrap();
        let relay_srv = tokio::spawn(async move {
            axum::serve(relay_listener, relay_app.into_make_service_with_connect_info::<SocketAddr>())
                .await
                .unwrap();
        });

        // Wait briefly for events-ws listener subscription.
        tokio::time::sleep(StdDuration::from_millis(80)).await;

        let mut browser_req = format!("ws://{relay_addr}/v1/mdns-ssh/ws").into_client_request().unwrap();
        browser_req.headers_mut().insert(
            ORIGIN,
            format!("https://mdns-{raw_token}.aixnn.com").parse().unwrap(),
        );
        let (mut browser_ws_conn, _) = connect_async(browser_req).await.unwrap();
        browser_ws_conn
            .send(ClientWsMessage::Text(json!({ "type": "auth", "username": "" }).to_string()))
            .await
            .unwrap();

        let offer = tokio::time::timeout(StdDuration::from_secs(3), offer_rx.recv())
            .await
            .unwrap()
            .unwrap();

        // 目标设备回调 Relay 时不携带 install_proof，仅提交 session_id + agent_ticket。
        let (mut agent_conn, _) = connect_async(format!("ws://{relay_addr}/v1/mdns-ssh/agent-ws"))
            .await
            .unwrap();
        agent_conn
            .send(ClientWsMessage::Text(
                json!({
                    "type": "authenticate_webssh_agent",
                    "device_id": device_id,
                    "session_id": offer["session_id"],
                    "agent_ticket": offer["agent_ticket"],
                })
                .to_string(),
            ))
            .await
            .unwrap();

        let ready_frame = match tokio::time::timeout(StdDuration::from_secs(3), browser_ws_conn.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            ClientWsMessage::Text(t) => serde_json::from_str::<Value>(&t).unwrap(),
            other => panic!("unexpected frame: {other:?}"),
        };
        assert_eq!(ready_frame["type"], "ready");

        // Verify bidirectional terminal stream without touching control plane.
        browser_ws_conn
            .send(ClientWsMessage::Binary(b"uname -a\n".to_vec()))
            .await
            .unwrap();
        let agent_recv = tokio::time::timeout(StdDuration::from_secs(3), agent_conn.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(agent_recv.into_data(), b"uname -a\n");

        // Broadcast revocation over events-ws and confirm browser receives `revoked`.
        let _ = rev_tx.send(json!({ "type": "revoke_token", "token_id": token_id }).to_string());
        let revoked_frame = match tokio::time::timeout(StdDuration::from_secs(3), browser_ws_conn.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            ClientWsMessage::Text(t) => serde_json::from_str::<Value>(&t).unwrap(),
            other => panic!("unexpected frame: {other:?}"),
        };
        assert_eq!(revoked_frame["type"], "error");
        assert_eq!(revoked_frame["code"], "revoked");

        rev_task.abort();
        relay_srv.abort();
        cp_srv.abort();
    }
}
