//! Public TCP MagicDNS SSH Gateway (`ssh [<user>+]<token>@ssh.aixnn.com -p 2222`).
//!
//! Enables zero-install SSH access (especially for AI agents and unconfigured hosts)
//! without installing `aixnn` or configuring `ProxyCommand`, using the exact same
//! `device_ssh_access_tokens` table, `WebSshHub` live-revocation registry, and target
//! outbound `/v1/mdns-ssh/agent-ws` channel as WebSSH.
//!
//! Security boundaries:
//! - Standard SSH has no SNI/`Host` header, so the token (and optional `<user>+` prefix)
//!   is parsed from the SSH username before waking the target device.
//! - This is a bearer-only endpoint: neither the SSH username nor a public key
//!   authenticates an AIXNN account. A native grant remains usable when the owner
//!   configures a primary device.
//! - Every attempt is rate-limited per source IP and per token digest; revoked, expired,
//!   non-native (`allow_native_ssh = FALSE`), or inactive-device tokens fail closed.
//! - Password authentication and all TCP/UNIX-socket/X11/agent forwarding requests are
//!   unconditionally rejected (minimal `ssh.terminal` scope only).
//! - Live token/device revocation or `expires_at` expiry immediately tears down both
//!   the outer OpenSSH connection and the inner target agent WebSocket tunnel.

use super::*;
use crate::mdns_ssh::{
    begin_gateway_admission, finish_ssh_admission, generate_agent_ticket, normalize_raw_ssh_token,
    ActiveSessionGuard, PendingSessionGuard,
};
use axum::extract::ws::{Message as WsMessage, WebSocket};
use futures_util::StreamExt;
use russh::{
    client,
    keys::{ssh_key::private::Ed25519Keypair, PrivateKey, PublicKeyOrCertificate},
    server::{self, Auth, ChannelOpenHandle, Config, Msg, Session, VerifiedPublicKey},
    Channel, ChannelId, ChannelMsg, ChannelOpenFailure, ChannelReadHalf, ChannelWriteHalf,
    Disconnect, MethodKind, MethodSet, Pty,
};
use std::collections::VecDeque;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{watch, Semaphore},
    task::JoinHandle,
};

const MAX_GATEWAY_CONNECTIONS: usize = 256;
const GATEWAY_HANDSHAKE_TIMEOUT: StdDuration = StdDuration::from_secs(30);
const GATEWAY_PAIR_TIMEOUT: StdDuration = StdDuration::from_secs(15);
const GATEWAY_CHANNEL_REPLY_TIMEOUT: StdDuration = StdDuration::from_secs(10);
const GATEWAY_BRIDGE_BUFFER_BYTES: usize = 64 * 1024;
const GATEWAY_INACTIVITY_TIMEOUT: StdDuration = StdDuration::from_secs(30 * 60);

/// Parsed SSH login username carrying either `<token>` or `<user>+<token>`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ParsedGatewayUser {
    pub requested_username: Option<String>,
    pub raw_token: String,
}

/// Parses an SSH username submitted to the public TCP SSH gateway.
///
/// Accepts:
/// - `<token>` or `mdns-<token>` / `mdns_<token>` (any username allowed when token has no restriction)
/// - `<username>+<token>` or `<username>+mdns-<token>` (`+` avoids `@` shell/SSH URI collisions)
///
/// Rejects ambiguous multiple `+`, whitespace, overly long strings, or invalid usernames.
pub(super) fn parse_gateway_ssh_user(user: &str) -> Option<ParsedGatewayUser> {
    let trimmed = user.trim();
    if trimmed.is_empty() || trimmed.len() > 160 || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return None;
    }

    let (requested_username, token_segment) = if let Some((left, right)) = trimmed.split_once('+')
    {
        // 严格拒绝多个 '+'，防止用户名/令牌边界被歧义解析绕过。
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

/// Runs the public TCP SSH gateway accept loop until the listener closes.
pub(super) async fn run_ssh_gateway(
    listener: TcpListener,
    host_key_seed: [u8; 32],
    state: AppState,
) {
    let host_key = PrivateKey::from(Ed25519Keypair::from_seed(&host_key_seed));
    let mut config = Config::default();
    config.server_id = russh::SshId::Standard("SSH-2.0-aixnn_ssh_gateway".into());
    // 默认优先使用 none（免交互凭 SSH 用户名里的 token 认证），同时保留 publickey 让显式配置密钥的客户端也能继续握手校验。
    config.methods = MethodSet::from(&[MethodKind::None, MethodKind::PublicKey][..]);
    config.auth_rejection_time = StdDuration::from_millis(500);
    config.auth_rejection_time_initial = Some(StdDuration::from_millis(0));
    config.keys.push(host_key);
    config.inactivity_timeout = Some(GATEWAY_INACTIVITY_TIMEOUT);
    config.keepalive_interval = Some(StdDuration::from_secs(15));
    config.keepalive_max = 3;
    config.nodelay = true;
    let server_config = Arc::new(config);

    let permits = Arc::new(Semaphore::new(MAX_GATEWAY_CONNECTIONS));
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
    server_config: Arc<Config>,
    state: AppState,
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

    // 在完成认证前强制 30s 握手超时，防止未授权慢连接长期占用网关并发槽位。
    let handshake_deadline = tokio::time::sleep(GATEWAY_HANDSHAKE_TIMEOUT);
    tokio::pin!(handshake_deadline);

    let (mut cancel_rx, expires_at) = tokio::select! {
        biased;
        _ = &mut running => return,
        res = &mut auth_notify_rx => match res {
            Ok(pair) => pair,
            Err(_) => {
                let _ = outer_handle
                    .disconnect(
                        Disconnect::ByApplication,
                        "SSH authentication failed".into(),
                        "en".into(),
                    )
                    .await;
                let _ = tokio::time::timeout(StdDuration::from_secs(2), running).await;
                return;
            }
        },
        _ = &mut handshake_deadline => {
            let _ = outer_handle
                .disconnect(
                    Disconnect::ByApplication,
                    "SSH authentication timeout".into(),
                    "en".into(),
                )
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

    // 即便客户端处于完全空闲状态，一旦 token 被吊销或过期也立即下发 SSH Disconnect 切断会话。
    tokio::select! {
        biased;
        _ = &mut running => {}
        _ = wait_for_true(&mut cancel_rx) => {
            let _ = outer_handle
                .disconnect(
                    Disconnect::ByApplication,
                    "SSH authorization revoked".into(),
                    "en".into(),
                )
                .await;
            let _ = tokio::time::timeout(StdDuration::from_secs(2), running).await;
        }
        _ = &mut expiry_sleep => {
            let _ = outer_handle
                .disconnect(
                    Disconnect::ByApplication,
                    "SSH token expired".into(),
                    "en".into(),
                )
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

/// Inner russh client handler connecting across the WS <-> Duplex bridge to the target device's
/// `EmbeddedSshServer`. Host key checks accept the authenticated WebSocket endpoint directly because
/// transport authenticity is already guaranteed by TLS + device `install_proof` + single-use `agent_ticket`.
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
    pending_replies: Arc<tokio::sync::Mutex<VecDeque<oneshot::Sender<bool>>>>,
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
    state: AppState,
    peer_addr: SocketAddr,
    auth_notify_tx: Option<oneshot::Sender<(watch::Receiver<bool>, DateTime<Utc>)>>,
    session: Option<AuthenticatedGatewaySession>,
    channels: HashMap<ChannelId, BridgedChannel>,
}

impl GatewayServerHandler {
    fn new(
        state: AppState,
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
        let Some(parsed) = parse_gateway_ssh_user(user) else {
            return Auth::reject();
        };

        // 按源 IP 与 token 摘要双重限流，防止网关暴露公网后遭暴力枚举或频繁唤醒在线设备。
        let peer_ip = self.peer_addr.ip().to_string();
        if rate_limit(
            &self.state.db,
            "mdns-ssh-gateway-ip",
            &peer_ip,
            60,
            Duration::minutes(15),
        )
        .await
        .is_err()
        {
            return Auth::reject();
        }
        let digest = token_hash(&parsed.raw_token);
        if rate_limit(
            &self.state.db,
            "mdns-ssh-gateway-token",
            &digest,
            30,
            Duration::minutes(15),
        )
        .await
        .is_err()
        {
            return Auth::reject();
        }

        let row: Option<(Uuid, String, Option<String>, DateTime<Utc>)> = sqlx::query_as::query_as(
            "SELECT t.id, t.device_id, t.allowed_username, t.expires_at
                 FROM device_ssh_access_tokens t
                 JOIN devices d ON d.id = t.device_id
                 WHERE t.token_hash=$1
                   AND t.revoked_at IS NULL
                   AND t.expires_at > now()
                   AND t.allow_native_ssh = TRUE
                   AND d.status = 'active'",
        )
        .bind(&digest)
        .fetch_optional(&self.state.db)
        .await
        .ok()
        .flatten();

        let Some((token_id, device_id, allowed_username, expires_at)) = row else {
            return Auth::reject();
        };

        // 若令牌限定了用户名，仅当 `<user>+<token>` 中的 `<user>` 精确匹配才允许唤醒目标端。
        if let Some(expected) = allowed_username.as_deref() {
            if parsed.requested_username.as_deref() != Some(expected) {
                return Auth::reject();
            }
        }

        let session_id = Uuid::new_v4();
        let agent_ticket = generate_agent_ticket();
        let ticket_hash = token_hash(&agent_ticket);
        let Ok(pair_rx) = self
            .state
            .webssh_hub
            .register_pending(session_id, device_id.clone(), token_id, ticket_hash)
            .await
        else {
            return Auth::reject();
        };
        let mut pending_guard = PendingSessionGuard::new(self.state.webssh_hub.clone(), session_id);

        let Ok(tx) = begin_gateway_admission(&self.state.db, &device_id, token_id).await else {
            return Auth::reject();
        };
        let sent = self
            .state
            .signaling
            .send_device(
                &device_id,
                json!({
                    "type": "ssh_gateway_offer",
                    "session_id": session_id,
                    "agent_ticket": agent_ticket,
                    "token_id": token_id,
                    "allowed_username": allowed_username,
                    "expires_at": expires_at,
                }),
            )
            .await;
        if finish_ssh_admission(tx).await.is_err() || !sent {
            return Auth::reject();
        }

        let agent_socket = match tokio::time::timeout(GATEWAY_PAIR_TIMEOUT, pair_rx).await {
            Ok(Ok(socket)) => {
                pending_guard.disarm();
                socket
            }
            _ => return Auth::reject(),
        };
        let active_guard = ActiveSessionGuard::new(self.state.webssh_hub.clone(), session_id);
        let Some(cancel_rx) = self.state.webssh_hub.active_cancel_rx(session_id).await else {
            return Auth::reject();
        };

        // 在后端内存双工管道与目标端出站 agent-ws 之间桥接原始 SSH 加密流。
        let (client_io, bridge_io) = tokio::io::duplex(GATEWAY_BRIDGE_BUFFER_BYTES);
        let (bridge_stop_tx, bridge_stop_rx) = watch::channel(false);
        let bridge_task = tokio::spawn(pump_agent_ws_to_duplex(
            agent_socket,
            bridge_io,
            cancel_rx.clone(),
            bridge_stop_rx,
            expires_at,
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

        let effective_user = parsed
            .requested_username
            .as_deref()
            .or(allowed_username.as_deref())
            .unwrap_or("aixnn");
        match client_handle.authenticate_none(effective_user).await {
            Ok(result) if result.success() => {}
            _ => {
                let _ = client_handle
                    .disconnect(Disconnect::ByApplication, "", "")
                    .await;
                bridge_task.abort();
                return Auth::reject();
            }
        }

        let admission = async {
            let mut tx = begin_gateway_admission(&self.state.db, &device_id, token_id).await?;
            sqlx::query::query(
                "UPDATE device_ssh_access_tokens SET last_used_at=now() WHERE id=$1",
            )
            .bind(token_id)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            audit_tx(
                &mut tx,
                None,
                Some(&device_id),
                "mdns_ssh.gateway_connected",
                json!({
                    "token_id": token_id,
                    "session_id": session_id,
                    "username": effective_user,
                    "peer_ip": peer_ip,
                }),
            )
            .await?;
            tx.commit().await.map_err(|_| ApiError::Internal)
        }
        .await;
        if admission.is_err() {
            bridge_task.abort();
            return Auth::reject();
        }

        if let Some(notify) = self.auth_notify_tx.take() {
            let _ = notify.send((cancel_rx, expires_at));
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
        channel: &BridgedChannel,
        rx: oneshot::Receiver<bool>,
        outer_id: ChannelId,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        let ok = tokio::time::timeout(GATEWAY_CHANNEL_REPLY_TIMEOUT, rx)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(false);
        let _ = &channel;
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
            _ = &mut expiry_sleep => {
                break;
            }
            read_res = duplex_read.read(&mut buf) => {
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if ws.send(WsMessage::Binary(buf[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                }
            }
            frame = ws.next() => {
                match frame {
                    Some(Ok(WsMessage::Binary(data))) => {
                        if duplex_write.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(WsMessage::Ping(payload))) => {
                        let _ = ws.send(WsMessage::Pong(payload)).await;
                    }
                    Some(Ok(WsMessage::Pong(_))) => {}
                    Some(Ok(WsMessage::Close(_))) | Some(Err(_)) | None => break,
                    Some(Ok(WsMessage::Text(_))) => {}
                }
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
    pending_replies: Arc<tokio::sync::Mutex<VecDeque<oneshot::Sender<bool>>>>,
) {
    while let Some(msg) = read_half.wait().await {
        match msg {
            ChannelMsg::Data { data } => {
                if outer_handle.data(outer_id, data).await.is_err() {
                    break;
                }
            }
            ChannelMsg::ExtendedData { data, ext } => {
                if outer_handle
                    .extended_data(outer_id, ext, data)
                    .await
                    .is_err()
                {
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
                let _ = outer_handle
                    .exit_status_request(outer_id, exit_status)
                    .await;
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
    // 确保通道意外中断时不会让外层请求无限等待挂起的回复 oneshot。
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
        // 明确禁止口令认证，防止暴力猜测或误认为支持宿主机 OS 密码。
        Ok(Auth::reject())
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        _offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        // 若 token 语法非法，直接拒绝公钥试探，避免无效的签名交互。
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
        let pending_replies = Arc::new(tokio::sync::Mutex::new(VecDeque::new()));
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
        // 严格限制为最小化 ssh.terminal 作用域，拒绝任何 `-L` / `-D` 端口转发请求。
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
        Self::await_channel_reply(bridged, rx, channel, session).await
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
        Self::await_channel_reply(bridged, rx, channel, session).await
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
        Self::await_channel_reply(bridged, rx, channel, session).await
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
        Self::await_channel_reply(bridged, rx, channel, session).await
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
        Self::await_channel_reply(bridged, rx, channel, session).await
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_and_rejects_invalid_gateway_ssh_users() {
        let tok = "abcdef1234567890abcdef1234567890";
        assert_eq!(
            parse_gateway_ssh_user(tok),
            Some(ParsedGatewayUser {
                requested_username: None,
                raw_token: tok.into(),
            })
        );
        assert_eq!(
            parse_gateway_ssh_user(&format!("MDNS-{tok}")),
            Some(ParsedGatewayUser {
                requested_username: None,
                raw_token: tok.into(),
            })
        );
        assert_eq!(
            parse_gateway_ssh_user(&format!("alice_01.ops+{tok}")),
            Some(ParsedGatewayUser {
                requested_username: Some("alice_01.ops".into()),
                raw_token: tok.into(),
            })
        );
        assert_eq!(
            parse_gateway_ssh_user(&format!("bob+mdns_{tok}")),
            Some(ParsedGatewayUser {
                requested_username: Some("bob".into()),
                raw_token: tok.into(),
            })
        );

        assert!(parse_gateway_ssh_user("").is_none());
        assert!(parse_gateway_ssh_user("short").is_none());
        assert!(parse_gateway_ssh_user(&format!("+{tok}")).is_none());
        assert!(parse_gateway_ssh_user(&format!("alice+bob+{tok}")).is_none());
        assert!(parse_gateway_ssh_user(&format!("bad user+{tok}")).is_none());
        assert!(parse_gateway_ssh_user(&format!("alice@host+{tok}")).is_none());
    }
}
