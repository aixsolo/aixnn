//! Target-side outbound WebSSH agent (`webssh_agent`) bridging a browser
//! WebSocket session paired in the control plane (`wss://<host>/v1/mdns-ssh/agent-ws`)
//! directly to a local interactive PTY shell spawned via `embedded_sshd::spawn_local_pty_shell`.
//!
//! Security boundaries:
//! - Only invoked when `direct_offer_agent` receives a server-originated
//!   `webssh_offer` over the authenticated `authenticate_device` channel.
//! - Authenticates to `/v1/mdns-ssh/agent-ws` using the device's persistent
//!   `install_proof` and the single-use `agent_ticket` for that exact `session_id`.
//! - Never parses browser `Origin` headers (outbound native WS with `include_browser_origin = false`).
//! - Terminates the PTY child immediately upon `stop`, `expires_at`, or WS close.

use crate::{
    direct_offer_agent::connect_native_rendezvous_with_config,
    embedded_sshd::spawn_local_pty_shell,
};
use chrono::{DateTime, Utc};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::watch,
};
use tokio_tungstenite::tungstenite::Message;

const AGENT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const SSH_GATEWAY_DUPLEX_BYTES: usize = 64 * 1024;

/// Tracks active MagicDNS WebSSH & SSH Gateway sessions by `token_id` so signaling
/// `mdns_ssh_revoke` / `mdns_ssh_revoke_all` tears down local PTY/sshd sessions immediately,
/// including sessions bridged through standalone Relay nodes.
#[derive(Default)]
pub(crate) struct MdnsSshCancelRegistry {
    inner: Mutex<MdnsSshCancelState>,
}

#[derive(Default)]
struct MdnsSshCancelState {
    next_id: u64,
    tokens: HashMap<String, Vec<(u64, watch::Sender<bool>)>>,
}

pub(crate) struct MdnsSshCancelGuard {
    registry: Arc<MdnsSshCancelRegistry>,
    token_id: String,
    entry_id: u64,
}

impl Drop for MdnsSshCancelGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.registry.inner.lock() {
            if let Some(entries) = guard.tokens.get_mut(&self.token_id) {
                entries.retain(|(id, _)| *id != self.entry_id);
                if entries.is_empty() {
                    guard.tokens.remove(&self.token_id);
                }
            }
        }
    }
}

impl MdnsSshCancelRegistry {
    pub(crate) fn register(
        self: &Arc<Self>,
        token_id: &str,
    ) -> (watch::Receiver<bool>, MdnsSshCancelGuard) {
        let normalized = token_id.trim().to_ascii_lowercase();
        let (tx, rx) = watch::channel(false);
        let entry_id = if let Ok(mut guard) = self.inner.lock() {
            let id = guard.next_id;
            guard.next_id = guard.next_id.wrapping_add(1);
            guard
                .tokens
                .entry(normalized.clone())
                .or_default()
                .push((id, tx));
            id
        } else {
            0
        };
        (
            rx,
            MdnsSshCancelGuard {
                registry: Arc::clone(self),
                token_id: normalized,
                entry_id,
            },
        )
    }

    pub(crate) fn revoke_token(&self, token_id: &str) {
        let normalized = token_id.trim().to_ascii_lowercase();
        if let Ok(guard) = self.inner.lock() {
            if let Some(entries) = guard.tokens.get(&normalized) {
                for (_, tx) in entries {
                    let _ = tx.send(true);
                }
            }
        }
    }

    pub(crate) fn revoke_all(&self) {
        if let Ok(guard) = self.inner.lock() {
            for entries in guard.tokens.values() {
                for (_, tx) in entries {
                    let _ = tx.send(true);
                }
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WebSshOffer {
    #[serde(rename = "type")]
    pub kind: String,
    pub session_id: String,
    pub agent_ticket: String,
    pub token_id: String,
    #[serde(default)]
    pub username: String,
    #[serde(default = "default_cols")]
    pub cols: u16,
    #[serde(default = "default_rows")]
    pub rows: u16,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub agent_ws_url: Option<String>,
}

fn default_cols() -> u16 {
    120
}

fn default_rows() -> u16 {
    36
}

impl WebSshOffer {
    /// Validates parsed wire fields and clamps PTY dimensions to bounded bounds.
    pub fn parse_and_validate(text: &str) -> Result<Self, &'static str> {
        let mut offer: Self = serde_json::from_str(text).map_err(|_| "malformed webssh offer")?;
        if offer.kind != "webssh_offer" {
            return Err("unexpected offer type");
        }
        if !is_valid_uuid(&offer.session_id) || !is_valid_uuid(&offer.token_id) {
            return Err("invalid webssh identifier");
        }
        if !(16..=256).contains(&offer.agent_ticket.len()) {
            return Err("invalid webssh agent ticket");
        }
        if offer.expires_at <= Utc::now() {
            return Err("webssh offer already expired");
        }
        offer.cols = offer.cols.clamp(2, 500);
        offer.rows = offer.rows.clamp(2, 500);
        if let Some(raw_url) = offer.agent_ws_url.as_deref() {
            offer.agent_ws_url = Some(validate_relay_agent_ws_url(raw_url)?);
        }
        Ok(offer)
    }
}

/// Server-originated signaling offer for zero-install TCP SSH gateway sessions
/// (`ssh [<user>+]<token>@ssh.aixnn.com -p 2222`).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SshGatewayOffer {
    #[serde(rename = "type")]
    pub kind: String,
    pub session_id: String,
    pub agent_ticket: String,
    pub token_id: String,
    #[serde(default)]
    pub allowed_username: Option<String>,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub agent_ws_url: Option<String>,
}

impl SshGatewayOffer {
    /// Validates offer schema, identifiers, ticket length, and expiry before spawning local sshd.
    pub fn parse_and_validate(text: &str) -> Result<Self, &'static str> {
        let mut offer: Self =
            serde_json::from_str(text).map_err(|_| "malformed ssh gateway offer")?;
        if offer.kind != "ssh_gateway_offer" {
            return Err("unexpected ssh gateway offer type");
        }
        if !is_valid_uuid(&offer.session_id) || !is_valid_uuid(&offer.token_id) {
            return Err("invalid ssh gateway identifier");
        }
        if !(16..=256).contains(&offer.agent_ticket.len()) {
            return Err("invalid ssh gateway agent ticket");
        }
        if offer.expires_at <= Utc::now() {
            return Err("ssh gateway offer already expired");
        }
        if let Some(raw_url) = offer.agent_ws_url.as_deref() {
            offer.agent_ws_url = Some(validate_relay_agent_ws_url(raw_url)?);
        }
        Ok(offer)
    }
}

/// Validates an optional Relay `agent_ws_url` override before outbound dialing.
/// Enforces `wss://` (or `ws://` on loopback only) and exact path `/v1/mdns-ssh/agent-ws`.
pub fn validate_relay_agent_ws_url(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err("invalid relay agent_ws_url length");
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|_| "invalid relay agent_ws_url")?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("relay agent_ws_url must not embed credentials");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("relay agent_ws_url must not include query or fragment");
    }
    if parsed.path() != "/v1/mdns-ssh/agent-ws" {
        return Err("relay agent_ws_url path must be /v1/mdns-ssh/agent-ws");
    }
    let host = parsed
        .host_str()
        .map(|h| h.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase())
        .ok_or("relay agent_ws_url missing host")?;
    match parsed.scheme() {
        "wss" => Ok(parsed.to_string()),
        "ws" if matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1") => {
            Ok(parsed.to_string())
        }
        _ => Err("relay agent_ws_url must use wss:// (or loopback ws://)"),
    }
}

/// Selects target WebSocket endpoint and builds auth JSON; omits `install_proof` when
/// dialing an offloaded Relay node so persistent device credentials stay on the control plane.
pub(crate) fn resolve_agent_target_and_auth(
    ws_base_url: &str,
    relay_agent_ws_url: Option<&str>,
    device_id: &str,
    install_proof: &str,
    session_id: &str,
    agent_ticket: &str,
) -> Result<(String, String), String> {
    if let Some(relay_url) = relay_agent_ws_url {
        let validated = validate_relay_agent_ws_url(relay_url).map_err(str::to_owned)?;
        let auth = json!({
            "type": "authenticate_webssh_agent",
            "device_id": device_id,
            "session_id": session_id,
            "agent_ticket": agent_ticket,
        })
        .to_string();
        Ok((validated, auth))
    } else {
        let cp_url = rendezvous_url_to_webssh_agent_url(ws_base_url)?;
        let auth = json!({
            "type": "authenticate_webssh_agent",
            "device_id": device_id,
            "install_proof": install_proof,
            "session_id": session_id,
            "agent_ticket": agent_ticket,
        })
        .to_string();
        Ok((cp_url, auth))
    }
}

fn is_valid_uuid(value: &str) -> bool {
    value.len() == 36
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// Converts the configured device rendezvous URL (e.g. `wss://aixnn.com/v1/rendezvous/ws`)
/// to the sibling native WebSSH agent pairing endpoint (`wss://aixnn.com/v1/mdns-ssh/agent-ws`).
pub(crate) fn rendezvous_url_to_webssh_agent_url(rendezvous_url: &str) -> Result<String, String> {
    let mut parsed = reqwest::Url::parse(rendezvous_url.trim())
        .map_err(|error| format!("Invalid rendezvous URL for WebSSH: {error}"))?;
    match parsed.scheme() {
        "wss" | "ws" => {}
        other => return Err(format!("Unsupported WebSSH WS scheme: {other}")),
    }
    parsed.set_path("/v1/mdns-ssh/agent-ws");
    parsed.set_query(None);
    parsed.set_fragment(None);
    Ok(parsed.to_string())
}

/// Connects outbound to either the assigned Relay `/v1/mdns-ssh/agent-ws` (ticket-only)
/// or control-plane WebSSH pairing socket (`install_proof` + `agent_ticket`), and bridges
/// a local PTY shell until exit, expiry, token revocation, or `stop`.
pub(crate) async fn run_webssh_session(
    ws_base_url: String,
    device_id: String,
    install_proof: String,
    offer: WebSshOffer,
    mut stop: watch::Receiver<bool>,
    mut token_cancel: watch::Receiver<bool>,
) {
    if *stop.borrow() || *token_cancel.borrow() {
        return;
    }
    let Ok((agent_ws_url, auth)) = resolve_agent_target_and_auth(
        &ws_base_url,
        offer.agent_ws_url.as_deref(),
        &device_id,
        &install_proof,
        &offer.session_id,
        &offer.agent_ticket,
    ) else {
        return;
    };

    let connect_fut = connect_native_rendezvous_with_config(&agent_ws_url, None, false);
    let (socket, _) = match tokio::time::timeout(AGENT_CONNECT_TIMEOUT, connect_fut).await {
        Ok(Ok(conn)) => conn,
        _ => return,
    };

    let (mut sink, mut stream) = socket.split();
    if sink.send(Message::Text(auth.into())).await.is_err() {
        return;
    }

    let mut pty = match spawn_local_pty_shell(offer.cols, offer.rows) {
        Ok(pty) => pty,
        Err(error) => {
            let err_frame = json!({ "type": "error", "message": error }).to_string();
            let _ = sink.send(Message::Text(err_frame.into())).await;
            let _ = sink.send(Message::Close(None)).await;
            return;
        }
    };

    let lifetime = (offer.expires_at - Utc::now())
        .to_std()
        .unwrap_or_else(|_| Duration::from_secs(0));
    let expiry_sleep = tokio::time::sleep(lifetime);
    tokio::pin!(expiry_sleep);

    let mut pty_eof = false;
    loop {
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
            changed = token_cancel.changed() => {
                if changed.is_err() || *token_cancel.borrow() {
                    break;
                }
            }
            _ = &mut expiry_sleep => {
                break;
            }
            chunk = pty.output_rx.recv(), if !pty_eof => match chunk {
                Some(bytes) => {
                    if sink.send(Message::Binary(bytes.into())).await.is_err() {
                        break;
                    }
                }
                None => {
                    pty_eof = true;
                    break;
                }
            },
            incoming = stream.next() => match incoming {
                Some(Ok(Message::Binary(data))) => {
                    if pty.input_tx.try_send(data.to_vec()).is_err() {
                        // Drop bursts gracefully without stalling async WS loop if PTY stdin buffer fills.
                    }
                }
                Some(Ok(Message::Text(text))) => {
                    if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
                        if parsed.get("type").and_then(Value::as_str) == Some("resize") {
                            if let (Some(cols), Some(rows)) = (
                                parsed.get("cols").and_then(Value::as_u64),
                                parsed.get("rows").and_then(Value::as_u64),
                            ) {
                                pty.resize(cols.clamp(2, 500) as u16, rows.clamp(2, 500) as u16);
                            }
                        }
                    }
                }
                Some(Ok(Message::Ping(payload))) => {
                    let _ = sink.send(Message::Pong(payload)).await;
                }
                Some(Ok(Message::Pong(_))) => {}
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                    break;
                }
                _ => {}
            }
        }
    }

    if pty_eof {
        let code = pty.wait_and_cleanup().await;
        let exit_frame = json!({ "type": "exit", "code": code }).to_string();
        let _ = sink.send(Message::Text(exit_frame.into())).await;
    } else {
        pty.terminate();
        let _ = tokio::time::timeout(Duration::from_secs(2), pty.wait_and_cleanup()).await;
    }
    let _ = sink.send(Message::Close(None)).await;
}

/// Pairs an outbound `agent-ws` WebSocket (Relay or Control Plane) with the local
/// `EmbeddedSshServer` over an in-memory duplex stream, enforcing expiry, token revocation, and stop.
pub(crate) async fn run_ssh_gateway_session(
    ws_base_url: String,
    device_id: String,
    install_proof: String,
    offer: SshGatewayOffer,
    embedded_sshd: Arc<crate::embedded_sshd::EmbeddedSshServer>,
    mut stop: watch::Receiver<bool>,
    mut token_cancel: watch::Receiver<bool>,
) {
    if *stop.borrow() || *token_cancel.borrow() {
        return;
    }
    let Ok((agent_ws_url, auth)) = resolve_agent_target_and_auth(
        &ws_base_url,
        offer.agent_ws_url.as_deref(),
        &device_id,
        &install_proof,
        &offer.session_id,
        &offer.agent_ticket,
    ) else {
        return;
    };

    let connect_fut = connect_native_rendezvous_with_config(&agent_ws_url, None, false);
    let (socket, _) = match tokio::time::timeout(AGENT_CONNECT_TIMEOUT, connect_fut).await {
        Ok(Ok(conn)) => conn,
        _ => return,
    };

    let (mut sink, mut stream) = socket.split();
    if sink.send(Message::Text(auth.into())).await.is_err() {
        return;
    }

    // 通过内存 DuplexStream 复用本地内置 russh 服务端，获得与 CTUN 完全一致的 exec/pty/scp 与用户名校验逻辑。
    let (bridge_io, sshd_io) = tokio::io::duplex(SSH_GATEWAY_DUPLEX_BYTES);
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let sshd_task = tauri::async_runtime::spawn(async move {
        embedded_sshd
            .serve_ctun_stream(sshd_io, offer.allowed_username, cancel_rx)
            .await;
    });

    let (mut bridge_read, mut bridge_write) = tokio::io::split(bridge_io);
    let lifetime = (offer.expires_at - Utc::now())
        .to_std()
        .unwrap_or_else(|_| Duration::from_secs(0));
    let expiry_sleep = tokio::time::sleep(lifetime);
    tokio::pin!(expiry_sleep);

    let mut buf = vec![0u8; 16 * 1024];
    loop {
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
            changed = token_cancel.changed() => {
                if changed.is_err() || *token_cancel.borrow() {
                    break;
                }
            }
            _ = &mut expiry_sleep => {
                break;
            }
            read_res = bridge_read.read(&mut buf) => {
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sink.send(Message::Binary(buf[..n].to_vec().into())).await.is_err() {
                            break;
                        }
                    }
                }
            }
            incoming = stream.next() => match incoming {
                Some(Ok(Message::Binary(data))) => {
                    if bridge_write.write_all(&data).await.is_err() {
                        break;
                    }
                }
                Some(Ok(Message::Ping(payload))) => {
                    let _ = sink.send(Message::Pong(payload)).await;
                }
                Some(Ok(Message::Pong(_))) => {}
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                    break;
                }
                _ => {}
            }
        }
    }

    let _ = cancel_tx.send(true);
    let _ = bridge_write.shutdown().await;
    let _ = sink.send(Message::Close(None)).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), sshd_task).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_rendezvous_url_to_webssh_agent_url() {
        assert_eq!(
            rendezvous_url_to_webssh_agent_url("wss://aixnn.com/v1/rendezvous/ws?foo=bar")
                .unwrap(),
            "wss://aixnn.com/v1/mdns-ssh/agent-ws"
        );
        assert_eq!(
            rendezvous_url_to_webssh_agent_url("ws://127.0.0.1:18080/v1/rendezvous/ws").unwrap(),
            "ws://127.0.0.1:18080/v1/mdns-ssh/agent-ws"
        );
        assert!(rendezvous_url_to_webssh_agent_url("https://aixnn.com/v1/rendezvous/ws").is_err());
    }

    #[test]
    fn validates_and_clamps_webssh_offer() {
        let future = (Utc::now() + chrono::Duration::minutes(10)).to_rfc3339();
        let raw = json!({
            "type": "webssh_offer",
            "session_id": "11111111-1111-1111-1111-111111111111",
            "agent_ticket": "0123456789abcdef0123456789abcdef",
            "token_id": "22222222-2222-2222-2222-222222222222",
            "username": "alice",
            "cols": 9999,
            "rows": 1,
            "expires_at": future,
        })
        .to_string();
        let parsed = WebSshOffer::parse_and_validate(&raw).unwrap();
        assert_eq!(parsed.cols, 500);
        assert_eq!(parsed.rows, 2);
        assert_eq!(parsed.username, "alice");

        let past = (Utc::now() - chrono::Duration::minutes(1)).to_rfc3339();
        let expired_raw = json!({
            "type": "webssh_offer",
            "session_id": "11111111-1111-1111-1111-111111111111",
            "agent_ticket": "0123456789abcdef0123456789abcdef",
            "token_id": "22222222-2222-2222-2222-222222222222",
            "expires_at": past,
        })
        .to_string();
        assert!(WebSshOffer::parse_and_validate(&expired_raw).is_err());
    }

    #[test]
    fn validates_ssh_gateway_offer() {
        let future = (Utc::now() + chrono::Duration::minutes(10)).to_rfc3339();
        let raw = json!({
            "type": "ssh_gateway_offer",
            "session_id": "11111111-1111-1111-1111-111111111111",
            "agent_ticket": "0123456789abcdef0123456789abcdef",
            "token_id": "22222222-2222-2222-2222-222222222222",
            "allowed_username": "ops",
            "expires_at": future,
        })
        .to_string();
        let parsed = SshGatewayOffer::parse_and_validate(&raw).unwrap();
        assert_eq!(parsed.allowed_username.as_deref(), Some("ops"));

        let past = (Utc::now() - chrono::Duration::minutes(1)).to_rfc3339();
        let expired_raw = json!({
            "type": "ssh_gateway_offer",
            "session_id": "11111111-1111-1111-1111-111111111111",
            "agent_ticket": "0123456789abcdef0123456789abcdef",
            "token_id": "22222222-2222-2222-2222-222222222222",
            "expires_at": past,
        })
        .to_string();
        assert!(SshGatewayOffer::parse_and_validate(&expired_raw).is_err());
    }

    #[test]
    fn relay_agent_url_validation_omits_install_proof_and_tracks_revocation() {
        assert_eq!(
            validate_relay_agent_ws_url("wss://relay-hk.aixnn.com/v1/mdns-ssh/agent-ws").unwrap(),
            "wss://relay-hk.aixnn.com/v1/mdns-ssh/agent-ws"
        );
        assert!(validate_relay_agent_ws_url("ws://relay-hk.aixnn.com/v1/mdns-ssh/agent-ws").is_err());
        assert!(validate_relay_agent_ws_url("ws://127.0.0.1:18082/v1/mdns-ssh/agent-ws").is_ok());
        assert!(validate_relay_agent_ws_url("wss://relay-hk.aixnn.com/other").is_err());

        let (relay_url, relay_auth) = resolve_agent_target_and_auth(
            "wss://aixnn.com/v1/rendezvous/ws",
            Some("wss://relay-hk.aixnn.com/v1/mdns-ssh/agent-ws"),
            "000123456789",
            "secret-proof",
            "11111111-1111-1111-1111-111111111111",
            "ticket-0123456789abcdef",
        )
        .unwrap();
        assert_eq!(relay_url, "wss://relay-hk.aixnn.com/v1/mdns-ssh/agent-ws");
        let parsed_relay: Value = serde_json::from_str(&relay_auth).unwrap();
        assert!(parsed_relay.get("install_proof").is_none());

        let (_, cp_auth) = resolve_agent_target_and_auth(
            "wss://aixnn.com/v1/rendezvous/ws",
            None,
            "000123456789",
            "secret-proof",
            "11111111-1111-1111-1111-111111111111",
            "ticket-0123456789abcdef",
        )
        .unwrap();
        let parsed_cp: Value = serde_json::from_str(&cp_auth).unwrap();
        assert_eq!(parsed_cp["install_proof"], "secret-proof");

        let registry = Arc::new(MdnsSshCancelRegistry::default());
        let (rx_a1, guard_a1) = registry.register("token-a");
        let (rx_a2, _guard_a2) = registry.register("TOKEN-A");
        let (rx_b, _guard_b) = registry.register("token-b");
        registry.revoke_token("token-a");
        assert!(*rx_a1.borrow());
        assert!(*rx_a2.borrow());
        assert!(!*rx_b.borrow());
        drop(guard_a1);
        registry.revoke_all();
        assert!(*rx_b.borrow());
    }
}
