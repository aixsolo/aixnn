//! MagicDNS SSH Access Tokens (`mdns-<token>.aixnn.com`), native CTUN SSH
//! token admission, and clientless WebSSH session pairing.
//!
//! Security boundaries:
//! - Plaintext tokens are generated from OS CSPRNG, returned once on creation,
//!   and persisted solely as SHA-256 digests in `device_ssh_access_tokens`.
//! - Every native SSH token connection binds to a `direct_ctun_sessions` row
//!   and enters `DirectOfferAgent` with `ssh.terminal` scope only (never full
//!   `device.connect` privileges) plus optional `allowed_username` enforcement.
//! - Browser WebSSH sessions never touch the control plane directly: after the
//!   token and optional username are verified, the target device establishes a
//!   dedicated outbound `agent-ws` connection authenticated with `install_proof`
//!   and a single-use `agent_ticket`, and the backend pumps only bounded frames.
//! - A MagicDNS SSH token is a device-scoped bearer credential, not an account credential;
//!   OpenSSH gateways accept native tokens independently of primary-device selection.
//!   WebSSH and CTUN retain their accountless admission restrictions. Authenticated
//!   same-account control must use the installation-bound primary-device approval flow.

use super::*;
use axum::extract::ws::WebSocket;
use axum::http::header::HOST;
use axum::extract::ws::Message as WsMessage;
use tokio::sync::{broadcast, watch};

const MAX_TOKENS_PER_DEVICE: i64 = 32;
const MIN_TOKEN_TTL_SECONDS: i64 = 60;
const MAX_TOKEN_TTL_SECONDS: i64 = 30 * 24 * 3600;
const MAX_WEBSSH_SESSIONS_PER_DEVICE: usize = 8;
const MAX_WEBSSH_TOTAL: usize = 256;
const WEBSSH_AUTH_TIMEOUT: StdDuration = StdDuration::from_secs(10);
const WEBSSH_PAIR_TIMEOUT: StdDuration = StdDuration::from_secs(15);
const WEBSSH_IDLE_TIMEOUT: StdDuration = StdDuration::from_secs(30 * 60);
const NATIVE_CTUN_LEASE_SECONDS: i64 = 300;
const DEFAULT_SSH_PORT: u16 = 12222;

#[derive(Clone)]
pub(super) struct WebSshHub {
    inner: Arc<Mutex<WebSshHubState>>,
    // 实时吊销广播通道：当 Token 被吊销或设备下线时，立即通知已连接的边缘 Relay 节点切断会话。
    revocation_tx: broadcast::Sender<String>,
}

impl Default for WebSshHub {
    fn default() -> Self {
        let (revocation_tx, _) = broadcast::channel(1024);
        Self {
            inner: Arc::new(Mutex::new(WebSshHubState::default())),
            revocation_tx,
        }
    }
}

#[derive(Default)]
struct WebSshHubState {
    pending: HashMap<Uuid, PendingWebSshSession>,
    active: HashMap<Uuid, ActiveWebSshHandle>,
}

struct PendingWebSshSession {
    device_id: String,
    token_id: Uuid,
    ticket_hash: String,
    tx: oneshot::Sender<WebSocket>,
}

struct ActiveWebSshHandle {
    token_id: Uuid,
    device_id: String,
    cancel: watch::Sender<bool>,
}

pub(super) struct PendingSessionGuard {
    hub: WebSshHub,
    session_id: Uuid,
    armed: bool,
}

impl PendingSessionGuard {
    pub(super) fn new(hub: WebSshHub, session_id: Uuid) -> Self {
        Self {
            hub,
            session_id,
            armed: true,
        }
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

/// Result returned after pairing an agent WebSocket to a waiting browser or SSH gateway session.
pub(super) struct ActiveSessionGuard {
    hub: WebSshHub,
    session_id: Uuid,
}

impl ActiveSessionGuard {
    pub(super) fn new(hub: WebSshHub, session_id: Uuid) -> Self {
        Self { hub, session_id }
    }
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

impl WebSshHub {
    /// Registers a pending browser WebSSH or TCP SSH gateway session waiting for the target device's
    /// outbound `agent-ws` connection, enforcing per-device and global bounds.
    pub(super) async fn register_pending(
        &self,
        session_id: Uuid,
        device_id: String,
        token_id: Uuid,
        ticket_hash: String,
    ) -> Result<oneshot::Receiver<WebSocket>, &'static str> {
        let mut guard = self.inner.lock().await;
        let total = guard.pending.len() + guard.active.len();
        if total >= MAX_WEBSSH_TOTAL {
            return Err("webssh_capacity_reached");
        }
        let device_count = guard
            .pending
            .values()
            .filter(|entry| entry.device_id == device_id)
            .count()
            + guard
                .active
                .values()
                .filter(|entry| entry.device_id == device_id)
                .count();
        if device_count >= MAX_WEBSSH_SESSIONS_PER_DEVICE {
            return Err("device_session_limit_reached");
        }
        let (tx, rx) = oneshot::channel();
        guard.pending.insert(
            session_id,
            PendingWebSshSession {
                device_id,
                token_id,
                ticket_hash,
                tx,
            },
        );
        Ok(rx)
    }

    pub(super) async fn remove_pending(&self, session_id: Uuid) {
        self.inner.lock().await.pending.remove(&session_id);
    }

    /// Pairs a verified device WebSocket with the matching pending browser session
    /// and promotes it into an active revocable session handle.
    async fn complete_pending(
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
        if pending.device_id != device_id || !constant_time_eq_hex(&pending.ticket_hash, ticket_hash)
        {
            return Err((agent_socket, "ticket_mismatch"));
        }
        let pending = guard
            .pending
            .remove(&session_id)
            .expect("pending entry checked immediately before removal");
        let (cancel, _) = watch::channel(false);
        let handle = ActiveWebSshHandle {
            token_id: pending.token_id,
            device_id: pending.device_id,
            cancel,
        };
        if let Err(returned_socket) = pending.tx.send(agent_socket) {
            return Err((returned_socket, "browser_disconnected"));
        }
        guard.active.insert(session_id, handle);
        Ok(())
    }

    pub(super) async fn active_cancel_rx(&self, session_id: Uuid) -> Option<watch::Receiver<bool>> {
        self.inner
            .lock()
            .await
            .active
            .get(&session_id)
            .map(|entry| entry.cancel.subscribe())
    }

    pub(super) async fn remove_active(&self, session_id: Uuid) {
        self.inner.lock().await.active.remove(&session_id);
    }

    pub(super) fn subscribe_revocations(&self) -> broadcast::Receiver<String> {
        self.revocation_tx.subscribe()
    }

    /// Immediately terminates every pending and active WebSSH session bound to `token_id`.
    pub(super) async fn revoke_token(&self, token_id: Uuid) {
        let mut guard = self.inner.lock().await;
        guard.pending.retain(|_, entry| entry.token_id != token_id);
        let to_cancel: Vec<Uuid> = guard
            .active
            .iter()
            .filter(|(_, entry)| entry.token_id == token_id)
            .map(|(session_id, _)| *session_id)
            .collect();
        for session_id in to_cancel {
            if let Some(entry) = guard.active.get(&session_id) {
                let _ = entry.cancel.send(true);
            }
        }
        drop(guard);
        let _ = self
            .revocation_tx
            .send(json!({ "type": "revoke_token", "token_id": token_id }).to_string());
    }

    /// Immediately terminates every pending and active WebSSH session targeting `device_id`.
    pub(super) async fn revoke_device(&self, device_id: &str) {
        let mut guard = self.inner.lock().await;
        guard.pending.retain(|_, entry| entry.device_id != device_id);
        let to_cancel: Vec<Uuid> = guard
            .active
            .iter()
            .filter(|(_, entry)| entry.device_id == device_id)
            .map(|(session_id, _)| *session_id)
            .collect();
        for session_id in to_cancel {
            if let Some(entry) = guard.active.get(&session_id) {
                let _ = entry.cancel.send(true);
            }
        }
        drop(guard);
        let _ = self
            .revocation_tx
            .send(json!({ "type": "revoke_device", "device_id": device_id }).to_string());
    }
}

#[derive(Deserialize)]
pub(super) struct CreateSshTokenRequest {
    #[serde(default)]
    label: String,
    #[serde(default)]
    allowed_username: Option<String>,
    expires_in_seconds: i64,
    #[serde(default)]
    never_expires: bool,
    #[serde(default = "default_true")]
    allow_native_ssh: bool,
    #[serde(default = "default_true")]
    allow_web_ssh: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Serialize)]
pub(super) struct SshTokenSummary {
    id: Uuid,
    device_id: String,
    token_prefix: String,
    label: String,
    allowed_username: Option<String>,
    allow_native_ssh: bool,
    allow_web_ssh: bool,
    expires_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    last_used_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl<'r> FromRow<'r, PgRow> for SshTokenSummary {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            device_id: row.try_get("device_id")?,
            token_prefix: row.try_get("token_prefix")?,
            label: row.try_get("label")?,
            allowed_username: row.try_get("allowed_username")?,
            allow_native_ssh: row.try_get("allow_native_ssh")?,
            allow_web_ssh: row.try_get("allow_web_ssh")?,
            expires_at: row.try_get("expires_at")?,
            revoked_at: row.try_get("revoked_at")?,
            last_used_at: row.try_get("last_used_at")?,
            created_at: row.try_get("created_at")?,
        })
    }
}

#[derive(Serialize)]
pub(super) struct CreateSshTokenResponse {
    token_info: SshTokenSummary,
    token: String,
    magic_dns_host: String,
    // 统一将公网 TCP SSH 网关直连命令作为主 ssh_command 返回，方便 AI 与无客户端设备零安装直接执行。
    ssh_command: String,
    direct_ssh_command: String,
    direct_ssh_host: String,
    direct_ssh_port: u16,
    client_ssh_command: String,
    web_url: String,
}

/// Account-wide SSH token summary enriched with target device metadata for the MagicDNS tab.
#[derive(Serialize)]
pub(super) struct AccountSshTokenSummary {
    id: Uuid,
    device_id: String,
    device_name: String,
    device_online: bool,
    platform: Option<String>,
    form_factor: Option<String>,
    token_prefix: String,
    label: String,
    allowed_username: Option<String>,
    allow_native_ssh: bool,
    allow_web_ssh: bool,
    expires_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    last_used_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

#[derive(Deserialize)]
pub(super) struct NativeSshConnectRequest {
    token: String,
    nonce: String,
}

#[derive(Deserialize)]
pub(super) struct NativeSshDisconnectRequest {
    token: String,
    device_id: String,
    direct_session_id: Uuid,
    nonce: String,
}

#[derive(Serialize)]
pub(super) struct NativeSshConnectResponse {
    device_id: String,
    allowed_username: Option<String>,
    endpoint: DeviceEndpointAdvertisement,
}

#[derive(Serialize)]
pub(super) struct WebSshSessionInfoResponse {
    label: String,
    device_name: String,
    requires_username: bool,
    expires_at: DateTime<Utc>,
    device_online: bool,
    // 若已配置边缘 Relay WebSSH，引导浏览器直连该 Relay WSS 端点，避免终端流量回源控制面。
    #[serde(skip_serializing_if = "Option::is_none")]
    relay_ws_url: Option<String>,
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

fn generate_ssh_token() -> String {
    // 16 CSPRNG bytes -> 32 lowercase hex chars so `mdns-<token>` is 37 chars (< 63 DNS label max)
    // and avoids uppercase ambiguity in DNS hostnames.
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(super) fn generate_agent_ticket() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(super) fn control_plane_domain(origin: &str) -> String {
    let trimmed = origin.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let host_port = without_scheme.split('/').next().unwrap_or("aixnn.com");
    let host = host_port
        .split(':')
        .next()
        .unwrap_or("aixnn.com")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        "aixnn.com".to_owned()
    } else {
        host
    }
}

/// Extracts and validates `<token>` from `mdns-<token>.<domain>` (or `mdns_<token>.<domain>`).
/// Returns lowercased alphanumeric token when length is `16..=64`.
pub(super) fn extract_mdns_token_from_host(host: &str) -> Option<String> {
    let host_no_port = host.trim().split(':').next()?.trim_end_matches('.');
    let first_label = host_no_port.split('.').next()?;
    // Must include at least one domain separator so bare single labels are rejected.
    if first_label.len() == host_no_port.len() {
        return None;
    }
    let rest = first_label
        .strip_prefix("mdns-")
        .or_else(|| first_label.strip_prefix("mdns_"))
        .or_else(|| first_label.strip_prefix("MDNS-"))
        .or_else(|| first_label.strip_prefix("MDNS_"))?;
    normalize_raw_ssh_token(rest)
}

pub(super) fn normalize_raw_ssh_token(raw: &str) -> Option<String> {
    let clean = raw.trim().to_ascii_lowercase();
    if (16..=64).contains(&clean.len()) && clean.bytes().all(|b| b.is_ascii_alphanumeric()) {
        Some(clean)
    } else {
        None
    }
}

/// Match CLI gateway routing even when a wildcard ProxyCommand is installed.
/// Using `<user>+<token>` embeds both the scoped OS username and bearer token in the standard SSH username
/// field because OpenSSH has no SNI/Host header on raw TCP connections.
pub(super) fn direct_ssh_command(
    gateway_host: &str,
    gateway_port: u16,
    token: &str,
    allowed_username: Option<&str>,
) -> String {
    let prefix = allowed_username
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(|user| format!("{user}+"))
        .unwrap_or_default();
    format!("ssh -o ProxyCommand=none -o ControlPath=none -p {gateway_port} {prefix}mdns-{token}@{gateway_host}")
}

/// Formats the AIXNN client ProxyCommand MagicDNS SSH command (`ssh [<user>@]mdns-<token>.aixnn.com -p 12222`).
pub(super) fn client_ssh_command(magic_dns_host: &str, allowed_username: Option<&str>) -> String {
    match allowed_username.map(str::trim).filter(|u| !u.is_empty()) {
        Some(user) => format!("ssh {user}@{magic_dns_host} -p {DEFAULT_SSH_PORT}"),
        None => format!("ssh {magic_dns_host} -p {DEFAULT_SSH_PORT}"),
    }
}

fn validate_allowed_username(raw: Option<&str>) -> ApiResult<Option<String>> {
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    if value.len() > 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ApiError::BadRequest(
            "allowed_username must be 1-64 ASCII characters [A-Za-z0-9._-]",
        ));
    }
    Ok(Some(value.to_owned()))
}

fn token_from_request_headers(headers: &HeaderMap) -> Option<String> {
    // Production traffic arrives with `Host: mdns-<token>.aixnn.com`.
    // The optional fallback header facilitates local test suites without wildcard DNS.
    headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(extract_mdns_token_from_host)
        .or_else(|| {
            headers
                .get("x-aixnn-ssh-token")
                .and_then(|v| v.to_str().ok())
                .and_then(normalize_raw_ssh_token)
        })
}

async fn optional_authenticated_account(
    db: &PgPool,
    headers: &HeaderMap,
) -> ApiResult<Option<Uuid>> {
    // No account credential is an explicit bearer-only request. A supplied but
    // invalid account credential (or a failed lookup) must not become one.
    match headers.get_all(AUTHORIZATION).iter().count() {
        0 => Ok(None),
        1 => authenticated_account(db, headers).await.map(Some),
        _ => Err(ApiError::Unauthorized),
    }
}

pub(super) fn require_accountless_ssh_admission(owner_has_primary: bool) -> ApiResult<()> {
    if owner_has_primary {
        return Err(crate::primary_device::protocol_required());
    }
    Ok(())
}

fn require_ssh_admission(
    actor: Option<Uuid>,
    owner: Option<Uuid>,
    owner_has_primary: bool,
) -> ApiResult<()> {
    match actor {
        None => require_accountless_ssh_admission(owner_has_primary),
        Some(actor) if Some(actor) == owner => Err(crate::primary_device::protocol_required()),
        Some(_) => Ok(()),
    }
}

/// Recheck admission and hold it ordered against first selection until the caller
/// enqueues the offer or finishes authorizing a connection. Never hold this lock
/// across an agent handshake or peer I/O.
pub(super) async fn begin_ssh_admission(
    db: &PgPool,
    device_id: &str,
    actor: Option<Uuid>,
) -> ApiResult<Transaction<'static, Postgres>> {
    // The existence query must acquire its snapshot after the advisory lock,
    // even when the database role's default isolation is stronger.
    let mut tx = db
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await
        .map_err(|_| ApiError::Internal)?;
    let (owner,): (Option<Uuid>,) = sqlx::query_as::query_as(
        "SELECT owner_account_id FROM devices WHERE id=$1 AND status='active' FOR SHARE",
    )
    .bind(device_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?
    .ok_or(ApiError::Unauthorized)?;

    let owner_has_primary = if let (None, Some(owner)) = (actor, owner) {
        // Take locks in the same order as primary selection: device first, then
        // account. A new statement after the lock sees a concurrent selection.
        crate::primary_device::lock_account(&mut tx, owner).await?;
        sqlx::query_scalar::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM account_primary_devices WHERE account_id=$1)",
        )
        .bind(owner)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?
    } else {
        false
    };
    require_ssh_admission(actor, owner, owner_has_primary)?;
    Ok(tx)
}

pub(super) async fn finish_ssh_admission(tx: Transaction<'static, Postgres>) -> ApiResult<()> {
    // The transaction is read-only from the application's perspective; release
    // its locks before any network handshake or transferring control to the client.
    tx.rollback().await.map_err(|_| ApiError::Internal)
}

// The public OpenSSH transport authenticates the bearer, not an account session.
// Lock and revalidate the grant before each offer and after local gateway pairing.
// A primary-device change does not transfer ownership or invalidate native grants.
pub(super) async fn begin_gateway_admission(
    db: &PgPool,
    device_id: &str,
    token_id: Uuid,
) -> ApiResult<Transaction<'static, Postgres>> {
    let mut tx = db.begin().await.map_err(|_| ApiError::Internal)?;
    sqlx::query::query(
        "SELECT 1 FROM devices d JOIN device_ssh_access_tokens t ON t.device_id=d.id
         WHERE d.id=$1 AND d.status='active' AND t.id=$2
           AND t.created_by_account_id=d.owner_account_id AND t.allow_native_ssh
           AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp()
         FOR SHARE OF d FOR UPDATE OF t",
    )
    .bind(device_id)
    .bind(token_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?
    .ok_or(ApiError::Unauthorized)?;
    Ok(tx)
}

fn token_label(label: &str) -> ApiResult<&str> {
    let label = label.trim();
    if label.len() > 80 || label.chars().any(char::is_control) {
        return Err(ApiError::BadRequest(
            "Invalid SSH token label (maximum 80 bytes)",
        ));
    }
    Ok(if label.is_empty() { "SSH" } else { label })
}

fn token_expiry(seconds: i64, never: bool) -> ApiResult<DateTime<Utc>> {
    // Preserve the non-null RFC3339 timestamp contract with deployed agents.
    // Zero alone must never turn an invalid finite TTL into a permanent grant.
    match (seconds, never) {
        (0, true) => Ok(DateTime::from_timestamp(253_402_300_799, 0).unwrap()), // 9999-12-31T23:59:59Z
        (MIN_TOKEN_TTL_SECONDS..=MAX_TOKEN_TTL_SECONDS, false) => {
            Ok(Utc::now() + Duration::seconds(seconds))
        }
        _ => Err(ApiError::BadRequest(
            "expires_in_seconds must be 60..2592000 or 0 with never_expires=true",
        )),
    }
}

/// Owner creates an explicit bearer share for SSH only (`mdns-<token>.aixnn.com`).
/// Issuance records the account for audit; it does not bind presentation of the
/// token to that account or authorize same-account control via an account session.
pub(super) async fn create_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
    Json(input): Json<CreateSshTokenRequest>,
) -> ApiResult<Json<CreateSshTokenResponse>> {
    let owner = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, owner).await?;
    validate_device_id(&device_id)?;

    let label = token_label(&input.label)?;
    let expires_at = token_expiry(input.expires_in_seconds, input.never_expires)?;
    if !input.allow_native_ssh && !input.allow_web_ssh {
        return Err(ApiError::BadRequest(
            "At least one of allow_native_ssh or allow_web_ssh must be enabled",
        ));
    }
    let allowed_username = validate_allowed_username(input.allowed_username.as_deref())?;

    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let owned: Option<(String,)> = sqlx::query_as::query_as(
        "SELECT id FROM devices WHERE id=$1 AND owner_account_id=$2 AND status='active' FOR UPDATE",
    )
    .bind(&device_id)
    .bind(owner)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    if owned.is_none() {
        return Err(ApiError::Forbidden);
    }
    let mut allow_web_ssh = input.allow_web_ssh;
    if allow_web_ssh {
        // A WebSSH link cannot carry an independently authenticated account or
        // installation. Use the same admission decision at issuance so the UI
        // does not create a link the browser cannot use.
        crate::primary_device::lock_account(&mut tx, owner).await?;
        let protected: bool = sqlx::query_scalar::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM account_primary_devices WHERE account_id=$1)",
        )
        .bind(owner)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
        if require_accountless_ssh_admission(protected).is_err() {
            if !input.allow_native_ssh {
                return Err(ApiError::ConnectionConflict("web_ssh_primary_unsupported"));
            }
            // A combined request still grants direct OpenSSH. Never advertise
            // an unusable browser URL or enable WebSSH later on primary removal.
            allow_web_ssh = false;
        }
    }

    let active_count: (i64,) = sqlx::query_as::query_as(
        "SELECT count(*) FROM device_ssh_access_tokens WHERE device_id=$1 AND revoked_at IS NULL AND expires_at > now()",
    )
    .bind(&device_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    if active_count.0 >= MAX_TOKENS_PER_DEVICE {
        return Err(ApiError::BadRequest(
            "Maximum active SSH access tokens reached for this device",
        ));
    }

    let plaintext = generate_ssh_token();
    let digest = token_hash(&plaintext);
    let prefix = plaintext[..6].to_owned();
    let token_id = Uuid::new_v4();

    let token_info: SshTokenSummary = sqlx::query_as::query_as(
        "INSERT INTO device_ssh_access_tokens(
            id, device_id, created_by_account_id, token_hash, token_prefix, label,
            allowed_username, allow_native_ssh, allow_web_ssh, expires_at
         ) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
         RETURNING id, device_id, token_prefix, label, allowed_username, allow_native_ssh, allow_web_ssh, expires_at, revoked_at, last_used_at, created_at",
    )
    .bind(token_id)
    .bind(&device_id)
    .bind(owner)
    .bind(&digest)
    .bind(&prefix)
    .bind(label)
    .bind(&allowed_username)
    .bind(input.allow_native_ssh)
    .bind(allow_web_ssh)
    .bind(expires_at)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;

    audit_tx(
        &mut tx,
        Some(owner),
        Some(&device_id),
        "mdns_ssh.token_created",
        json!({
            "token_id": token_id,
            "token_prefix": prefix,
            "label": label,
            "allowed_username": allowed_username,
            "allow_native_ssh": input.allow_native_ssh,
            "allow_web_ssh": allow_web_ssh,
            "expires_at": expires_at,
        }),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;

    let domain = control_plane_domain(&state.device_enrollment_origin);
    let magic_dns_host = format!("mdns-{plaintext}.{domain}");
    let (resolved_gateway_host, resolved_gateway_port, _) =
        crate::relay_registry::resolve_ssh_gateway_for_device(
            &state.db,
            &state.relay_registry,
            &device_id,
            &state.ssh_gateway_host,
            state.ssh_gateway_port,
        )
        .await;
    let direct_cmd = direct_ssh_command(
        &resolved_gateway_host,
        resolved_gateway_port,
        &plaintext,
        token_info.allowed_username.as_deref(),
    );
    let client_cmd = client_ssh_command(&magic_dns_host, token_info.allowed_username.as_deref());
    let web_url = if allow_web_ssh {
        format!("https://{magic_dns_host}")
    } else {
        String::new()
    };

    Ok(Json(CreateSshTokenResponse {
        token_info,
        token: plaintext,
        magic_dns_host,
        ssh_command: direct_cmd.clone(),
        direct_ssh_command: direct_cmd,
        direct_ssh_host: resolved_gateway_host,
        direct_ssh_port: resolved_gateway_port,
        client_ssh_command: client_cmd,
        web_url,
    }))
}

/// Lists all MagicDNS SSH access tokens across all devices owned by the authenticated account.
/// Powers the dedicated `MagicDNS` management tab in the desktop client without leaking hashes.
pub(super) async fn list_account_tokens(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<AccountSshTokenSummary>>> {
    let owner = authenticated_account(&state.db, &headers).await?;
    let rows = sqlx::query::query(
        "SELECT t.id, t.device_id,
                CASE WHEN length(trim(d.display_name)) > 0 THEN d.display_name ELSE d.id END AS device_name,
                d.platform,
                d.form_factor,
                t.token_prefix, t.label, t.allowed_username, t.allow_native_ssh, t.allow_web_ssh,
                t.expires_at, t.revoked_at, t.last_used_at, t.created_at
         FROM device_ssh_access_tokens t
         JOIN devices d ON d.id = t.device_id
         WHERE d.owner_account_id=$1
         ORDER BY t.revoked_at IS NULL DESC, t.expires_at > now() DESC, t.created_at DESC
         LIMIT 200",
    )
    .bind(owner)
    .fetch_all(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let device_id: String = row.try_get("device_id").map_err(|_| ApiError::Internal)?;
        let device_online = state.signaling.is_device_online(&device_id).await;
        out.push(AccountSshTokenSummary {
            id: row.try_get("id").map_err(|_| ApiError::Internal)?,
            device_id,
            device_name: row.try_get("device_name").map_err(|_| ApiError::Internal)?,
            device_online,
            platform: row.try_get("platform").map_err(|_| ApiError::Internal)?,
            form_factor: row.try_get("form_factor").map_err(|_| ApiError::Internal)?,
            token_prefix: row.try_get("token_prefix").map_err(|_| ApiError::Internal)?,
            label: row.try_get("label").map_err(|_| ApiError::Internal)?,
            allowed_username: row
                .try_get("allowed_username")
                .map_err(|_| ApiError::Internal)?,
            allow_native_ssh: row
                .try_get("allow_native_ssh")
                .map_err(|_| ApiError::Internal)?,
            allow_web_ssh: row.try_get("allow_web_ssh").map_err(|_| ApiError::Internal)?,
            expires_at: row.try_get("expires_at").map_err(|_| ApiError::Internal)?,
            revoked_at: row.try_get("revoked_at").map_err(|_| ApiError::Internal)?,
            last_used_at: row.try_get("last_used_at").map_err(|_| ApiError::Internal)?,
            created_at: row.try_get("created_at").map_err(|_| ApiError::Internal)?,
        });
    }
    Ok(Json(out))
}

/// Lists MagicDNS SSH access tokens owned by the caller for `device_id`. Never returns plaintext or hash.
pub(super) async fn list_tokens(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
) -> ApiResult<Json<Vec<SshTokenSummary>>> {
    let owner = authenticated_account(&state.db, &headers).await?;
    validate_device_id(&device_id)?;
    let owned: Option<(String,)> = sqlx::query_as::query_as(
        "SELECT id FROM devices WHERE id=$1 AND owner_account_id=$2",
    )
    .bind(&device_id)
    .bind(owner)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    if owned.is_none() {
        return Err(ApiError::Forbidden);
    }

    let items: Vec<SshTokenSummary> = sqlx::query_as::query_as(
        "SELECT id, device_id, token_prefix, label, allowed_username, allow_native_ssh, allow_web_ssh, expires_at, revoked_at, last_used_at, created_at
         FROM device_ssh_access_tokens
         WHERE device_id=$1
         ORDER BY revoked_at IS NULL DESC, expires_at > now() DESC, created_at DESC
         LIMIT 100",
    )
    .bind(&device_id)
    .fetch_all(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    Ok(Json(items))
}

#[derive(Deserialize)]
pub(super) struct UpdateTokenLabel {
    label: String,
}

pub(super) async fn update_token_label(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((device_id, token_id)): Path<(String, Uuid)>,
    Json(input): Json<UpdateTokenLabel>,
) -> ApiResult<StatusCode> {
    let owner = authenticated_account(&state.db, &headers).await?;
    validate_device_id(&device_id)?;
    let label = token_label(&input.label)?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    sqlx::query::query(
        "UPDATE device_ssh_access_tokens t SET label=$4 FROM devices d
         WHERE t.id=$1 AND t.device_id=$2 AND d.id=t.device_id AND d.owner_account_id=$3
           AND t.revoked_at IS NULL RETURNING t.id",
    )
    .bind(token_id)
    .bind(&device_id)
    .bind(owner)
    .bind(label)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?
    .ok_or(ApiError::NotFound)?;
    audit_tx(
        &mut tx,
        Some(owner),
        Some(&device_id),
        "mdns_ssh.token_renamed",
        json!({ "token_id": token_id }),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Revokes a MagicDNS SSH access token and immediately tears down both CTUN and WebSSH sessions.
pub(super) async fn revoke_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((device_id, token_id)): Path<(String, Uuid)>,
) -> ApiResult<StatusCode> {
    let owner = authenticated_account(&state.db, &headers).await?;
    validate_device_id(&device_id)?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let changed = sqlx::query::query(
        "UPDATE device_ssh_access_tokens t SET revoked_at=COALESCE(revoked_at,now())
         FROM devices d
         WHERE t.id=$1 AND t.device_id=$2 AND d.id=t.device_id AND d.owner_account_id=$3 AND t.revoked_at IS NULL",
    )
    .bind(token_id)
    .bind(&device_id)
    .bind(owner)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    if changed.rows_affected() != 1 {
        return Err(ApiError::NotFound);
    }

    sqlx::query::query(
        "UPDATE direct_ctun_sessions SET revoked_at=COALESCE(revoked_at,now()) WHERE ssh_access_token_id=$1 AND revoked_at IS NULL",
    )
    .bind(token_id)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;

    audit_tx(
        &mut tx,
        Some(owner),
        Some(&device_id),
        "mdns_ssh.token_revoked",
        json!({ "token_id": token_id }),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;

    notify_direct_revocations(&state, &device_id).await;
    state.webssh_hub.revoke_token(token_id).await;
    // 同步向目标设备信令下行令牌吊销事件，确保经由边缘 Relay 桥接的本地终端也能立即断开。
    let _ = state
        .signaling
        .send_device(
            &device_id,
            json!({
                "type": "mdns_ssh_revoke",
                "token_id": token_id,
            }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Admits a native `aixnn ssh-proxy` client holding a MagicDNS SSH bearer token.
/// A client that authenticates as the current device owner must use the
/// primary-device control flow instead. When that owner has configured a primary
/// device, this endpoint only admits authenticated cross-account holders.
pub(super) async fn connect_native_ssh(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<NativeSshConnectRequest>,
) -> ApiResult<Json<NativeSshConnectResponse>> {
    let Some(token) = normalize_raw_ssh_token(&input.token) else {
        return Err(ApiError::Unauthorized);
    };
    validate_nonce(&input.nonce)?;
    let digest = token_hash(&token);
    rate_limit(
        &state.db,
        "mdns-ssh-connect",
        &digest,
        30,
        Duration::minutes(15),
    )
    .await?;

    let actor = optional_authenticated_account(&state.db, &headers).await?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;

    let row: Option<(Uuid, String, Option<String>, DateTime<Utc>, Option<Uuid>, bool)> =
        sqlx::query_as::query_as(
            "SELECT t.id, t.device_id, t.allowed_username, t.expires_at, d.owner_account_id,
                    EXISTS (SELECT 1 FROM account_primary_devices p WHERE p.account_id=d.owner_account_id)
             FROM device_ssh_access_tokens t
             JOIN devices d ON d.id = t.device_id
             WHERE t.token_hash=$1
               AND t.revoked_at IS NULL
               AND t.expires_at > now()
               AND t.allow_native_ssh = TRUE
               AND d.status = 'active'
             FOR UPDATE OF t",
        )
        .bind(&digest)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;

    let Some((token_id, device_id, allowed_username, token_expires_at, owner, owner_has_primary)) =
        row
    else {
        return Err(ApiError::Unauthorized);
    };
    require_ssh_admission(actor, owner, owner_has_primary)?;

    let direct_session_id = Uuid::new_v4();
    let session_expires =
        (Utc::now() + Duration::seconds(NATIVE_CTUN_LEASE_SECONDS)).min(token_expires_at);
    let mut endpoint: DeviceEndpointAdvertisement = sqlx::query_as::query_as(
        "SELECT $2 AS direct_session_id,
                $4 AS authorization_id,
                CASE WHEN cardinality(candidates)>0 THEN candidates[1] ELSE candidate END AS candidate,
                CASE WHEN cardinality(candidates)>0 THEN candidates ELSE ARRAY[candidate] END AS candidates,
                certificate_der_b64,
                certificate_fingerprint,
                LEAST(expires_at,$3) AS expires_at,
                relay_candidate,
                relay_route,
                turn_candidate,
                relay_node_id
         FROM device_endpoint_advertisements
         WHERE device_id=$1 AND expires_at>now()",
    )
    .bind(&device_id)
    .bind(direct_session_id)
    .bind(session_expires)
    .bind(token_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?
    .ok_or(ApiError::ConnectionConflict("device_not_ready"))?;

    sqlx::query::query(
        "INSERT INTO direct_ctun_sessions(
            id, access_grant_id, temporary_access_id, ssh_access_token_id,
            device_id, capability, nonce_hash, expires_at
         ) VALUES($1, NULL, NULL, $2, $3, 'ssh.terminal', $4, $5)",
    )
    .bind(direct_session_id)
    .bind(token_id)
    .bind(&device_id)
    .bind(token_hash(&input.nonce))
    .bind(session_expires)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;

    decorate_endpoint(&state, &mut endpoint).await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;

    let requester_label = actor
        .map(|account| account.to_string())
        .unwrap_or_else(|| format!("mdns_ssh_token:{token_id}"));
    let queued = async {
        let tx = begin_ssh_admission(&state.db, &device_id, actor).await?;
        dispatch_direct_offer(
            tx,
            &device_id,
            direct_session_id,
            state.signaling.queue_direct_offer(
                &device_id,
                direct_session_id,
                json!({
                    "type": "direct_offer",
                    "direct_session_id": direct_session_id,
                    "access_grant_id": token_id,
                    "capability": "ssh.terminal",
                    "nonce": input.nonce,
                    "expires_at": endpoint.expires_at,
                    "requires_local_confirmation": true,
                    "requester_account_id": requester_label,
                    "owner_account_id": owner,
                    "same_account": false,
                    "credential_kind": "mdns_ssh_token",
                    "requested_tool": "terminal",
                    "allowed_username": allowed_username,
                }),
            ),
        )
        .await
        .map(|queued| queued.and_then(Result::ok))
    }
    .await;
    let (queued, dispatch_error) = match queued {
        Ok(queued) => (queued, None),
        Err(error) => (None, Some(error)),
    };
    let queued_connection = queued.as_ref().map(|(connection, _)| *connection);
    let acknowledged = match queued {
        Some(queued) => state
            .signaling
            .wait_for_direct_offer(queued, direct_session_id, DIRECT_OFFER_ACK_TIMEOUT)
            .await
            .is_ok(),
        None => false,
    };

    let admission = async {
        if let Some(error) = dispatch_error {
            return Err(error);
        }
        if !acknowledged {
            return Err(ApiError::ConnectionConflict(if queued_connection.is_none() {
                "device_offline"
            } else {
                "connection_not_accepted"
            }));
        }
        let mut tx = begin_ssh_admission(&state.db, &device_id, actor).await?;
        let still_active: bool = sqlx::query_scalar::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM direct_ctun_sessions WHERE id=$1 AND device_id=$2
             AND revoked_at IS NULL AND expires_at>clock_timestamp())",
        )
        .bind(direct_session_id)
        .bind(&device_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
        if !still_active {
            return Err(ApiError::ConnectionConflict("connection_not_accepted"));
        }
        sqlx::query::query("UPDATE device_ssh_access_tokens SET last_used_at=now() WHERE id=$1")
            .bind(token_id)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
        audit_tx(
            &mut tx,
            actor,
            Some(&device_id),
            "mdns_ssh.native_connected",
            json!({ "token_id": token_id, "authenticated_actor": actor.is_some() }),
        )
        .await?;
        tx.commit().await.map_err(|_| ApiError::Internal)
    }
    .await;

    if let Err(error) = admission {
        sqlx::query::query(
            "UPDATE direct_ctun_sessions SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL",
        )
        .bind(direct_session_id)
        .execute(&state.db)
        .await
        .map_err(|_| ApiError::Internal)?;
        if let Some(connection) = queued_connection {
            let _ = state
                .signaling
                .send_device_for_connection(
                    &device_id,
                    connection,
                    json!({ "type": "direct_revoke", "direct_session_id": direct_session_id }),
                )
                .await;
        }
        return Err(error);
    }

    endpoint.credential_kind = Some("mdns_ssh_token".into());
    Ok(Json(NativeSshConnectResponse {
        device_id,
        allowed_username,
        endpoint,
    }))
}

/// Idempotently revokes a native `mdns-ssh` CTUN session when the `ssh-proxy`
/// tunnel closes or fails transport setup. Requires exact token + nonce match so
/// third parties cannot tear down someone else's session UUID.
pub(super) async fn disconnect_native_ssh(
    State(state): State<AppState>,
    Json(input): Json<NativeSshDisconnectRequest>,
) -> ApiResult<StatusCode> {
    let Some(token) = normalize_raw_ssh_token(&input.token) else {
        return Err(ApiError::Unauthorized);
    };
    validate_device_id(&input.device_id)?;
    validate_nonce(&input.nonce)?;
    rate_limit(
        &state.db,
        "mdns-ssh-disconnect",
        &input.device_id,
        40,
        Duration::minutes(15),
    )
    .await?;

    let updated = sqlx::query::query(
        "UPDATE direct_ctun_sessions s
         SET revoked_at=COALESCE(s.revoked_at, now())
         FROM device_ssh_access_tokens t
         WHERE s.id=$1
           AND s.device_id=$2
           AND s.ssh_access_token_id=t.id
           AND t.token_hash=$3
           AND s.nonce_hash=$4",
    )
    .bind(input.direct_session_id)
    .bind(&input.device_id)
    .bind(token_hash(&token))
    .bind(token_hash(&input.nonce))
    .execute(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;

    if updated.rows_affected() == 1 {
        let _ = state
            .signaling
            .send_device(
                &input.device_id,
                json!({ "type": "direct_revoke", "direct_session_id": input.direct_session_id }),
            )
            .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Returns non-sensitive metadata for the clientless WebSSH landing page (`mdns-<token>.aixnn.com`).
/// Never exposes `allowed_username` or raw `device_id`.
pub(super) async fn session_info(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<WebSshSessionInfoResponse>> {
    let Some(token) = token_from_request_headers(&headers) else {
        return Err(ApiError::NotFound);
    };
    let digest = token_hash(&token);
    let row: Option<(String, String, Option<String>, DateTime<Utc>, String)> =
        sqlx::query_as::query_as(
            "SELECT t.label, CASE WHEN length(trim(d.display_name)) > 0 THEN d.display_name ELSE 'AIXNN Device' END, t.allowed_username, t.expires_at, t.device_id
             FROM device_ssh_access_tokens t
             JOIN devices d ON d.id = t.device_id
             WHERE t.token_hash=$1
               AND t.revoked_at IS NULL
               AND t.expires_at > now()
               AND t.allow_web_ssh = TRUE
               AND d.status = 'active'",
        )
        .bind(&digest)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| ApiError::Internal)?;

    let Some((label, device_name, allowed_username, expires_at, device_id)) = row else {
        return Err(ApiError::NotFound);
    };
    let device_online = state.signaling.is_device_online(&device_id).await;
    let (_, _, relay_ws_url) = crate::relay_registry::resolve_ssh_gateway_for_device(
        &state.db,
        &state.relay_registry,
        &device_id,
        &state.ssh_gateway_host,
        state.ssh_gateway_port,
    )
    .await;
    Ok(Json(WebSshSessionInfoResponse {
        label,
        device_name,
        requires_username: allowed_username.is_some(),
        expires_at,
        device_online,
        relay_ws_url,
    }))
}

fn valid_webssh_browser_origin(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(ORIGIN).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(host) = headers.get(HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    if origin.eq_ignore_ascii_case(&format!("https://{host}")) {
        return true;
    }
    // Permit plain HTTP Origin only on local loopback test hosts.
    let bare_host = host.split(':').next().unwrap_or("");
    matches!(bare_host, "localhost" | "127.0.0.1")
        && origin.eq_ignore_ascii_case(&format!("http://{host}"))
}

/// Browser WebSocket entry point on `https://mdns-<token>.aixnn.com/v1/mdns-ssh/ws`.
pub(super) async fn browser_ws(
    State(state): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if !valid_webssh_browser_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(header_token) = token_from_request_headers(&headers) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let actor = match optional_authenticated_account(&state.db, &headers).await {
        Ok(actor) => actor,
        Err(error) => return error.into_response(),
    };
    ws.max_frame_size(64 * 1024)
        .max_message_size(64 * 1024)
        .on_upgrade(move |socket| handle_browser_socket(state, socket, header_token, actor))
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
    let _ = socket.send(Message::Text(payload)).await;
    let _ = socket.send(Message::Close(None)).await;
}

async fn send_ws_admission_error(socket: &mut WebSocket, error: ApiError) {
    let (code, message) = match error {
        ApiError::ConnectionConflict(code) => (
            code,
            "This SSH connection requires the primary-device approval protocol",
        ),
        ApiError::Unauthorized => ("unauthorized", "The SSH target is no longer available"),
        _ => ("internal_error", "WebSSH admission failed"),
    };
    send_ws_error(socket, code, message).await;
}

async fn handle_browser_socket(
    state: AppState,
    mut browser: WebSocket,
    raw_token: String,
    actor: Option<Uuid>,
) {
    let first = match tokio::time::timeout(WEBSSH_AUTH_TIMEOUT, browser.next()).await {
        Ok(Some(Ok(Message::Text(text)))) => text,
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

    let digest = token_hash(&raw_token);
    if rate_limit(
        &state.db,
        "mdns-webssh-connect",
        &digest,
        30,
        Duration::minutes(15),
    )
    .await
    .is_err()
    {
        send_ws_error(&mut browser, "rate_limited", "Too many WebSSH attempts").await;
        return;
    }

    let row: Option<(Uuid, String, String, String, Option<String>, DateTime<Utc>, Option<Uuid>, bool)> =
        sqlx::query_as::query_as(
            "SELECT t.id, t.device_id, t.label, CASE WHEN length(trim(d.display_name)) > 0 THEN d.display_name ELSE 'AIXNN Device' END,
                    t.allowed_username, t.expires_at, d.owner_account_id,
                    EXISTS (SELECT 1 FROM account_primary_devices p WHERE p.account_id=d.owner_account_id)
             FROM device_ssh_access_tokens t
             JOIN devices d ON d.id = t.device_id
             WHERE t.token_hash=$1
               AND t.revoked_at IS NULL
               AND t.expires_at > now()
               AND t.allow_web_ssh = TRUE
               AND d.status = 'active'",
        )
        .bind(&digest)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();

    let Some((
        token_id,
        device_id,
        label,
        device_name,
        allowed_username,
        expires_at,
        owner,
        owner_has_primary,
    )) = row
    else {
        send_ws_error(
            &mut browser,
            "unauthorized",
            "SSH token is invalid, expired, or revoked",
        )
        .await;
        return;
    };
    if let Err(error) = require_ssh_admission(actor, owner, owner_has_primary) {
        send_ws_admission_error(&mut browser, error).await;
        return;
    }

    let username = auth.username.trim();
    if let Some(expected) = allowed_username.as_deref() {
        if username != expected {
            send_ws_error(
                &mut browser,
                "invalid_username",
                "Username does not match token policy",
            )
            .await;
            return;
        }
    }

    let cols = auth.cols.unwrap_or(120).clamp(2, 500);
    let rows = auth.rows.unwrap_or(36).clamp(2, 500);
    let session_id = Uuid::new_v4();
    let agent_ticket = generate_agent_ticket();
    let ticket_hash = token_hash(&agent_ticket);

    let pair_rx = match state
        .webssh_hub
        .register_pending(session_id, device_id.clone(), token_id, ticket_hash)
        .await
    {
        Ok(rx) => rx,
        Err(code) => {
            send_ws_error(&mut browser, code, "WebSSH session limit reached").await;
            return;
        }
    };
    let mut pending_guard = PendingSessionGuard {
        hub: state.webssh_hub.clone(),
        session_id,
        armed: true,
    };

    let tx = match begin_ssh_admission(&state.db, &device_id, actor).await {
        Ok(tx) => tx,
        Err(error) => {
            send_ws_admission_error(&mut browser, error).await;
            return;
        }
    };
    let sent = state
        .signaling
        .send_device(
            &device_id,
            json!({
                "type": "webssh_offer",
                "session_id": session_id,
                "agent_ticket": agent_ticket,
                "token_id": token_id,
                "username": username,
                "cols": cols,
                "rows": rows,
                "expires_at": expires_at,
            }),
        )
        .await;
    if let Err(error) = finish_ssh_admission(tx).await {
        send_ws_admission_error(&mut browser, error).await;
        return;
    }
    if !sent {
        send_ws_error(&mut browser, "device_offline", "Target device is offline").await;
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
        hub: state.webssh_hub.clone(),
        session_id,
    };

    let Some(mut cancel_rx) = state.webssh_hub.active_cancel_rx(session_id).await else {
        send_ws_error(&mut browser, "revoked", "WebSSH session cancelled").await;
        return;
    };

    let admission = async {
        let tx = begin_ssh_admission(&state.db, &device_id, actor).await?;
        finish_ssh_admission(tx).await
    }
    .await;
    if let Err(error) = admission {
        send_ws_admission_error(&mut browser, error).await;
        let _ = agent.send(Message::Close(None)).await;
        return;
    }

    let ready_payload = json!({
        "type": "ready",
        "label": label,
        "device_name": device_name,
        "expires_at": expires_at,
    })
    .to_string();
    if browser.send(Message::Text(ready_payload)).await.is_err() {
        let _ = agent.send(Message::Close(None)).await;
        return;
    }
    let _ = sqlx::query::query("UPDATE device_ssh_access_tokens SET last_used_at=now() WHERE id=$1")
        .bind(token_id)
        .execute(&state.db)
        .await;
    let _ = audit(
        &state.db,
        actor,
        Some(&device_id),
        "mdns_ssh.web_connected",
        json!({ "token_id": token_id, "session_id": session_id, "username": username }),
    )
    .await;

    let lifetime = (expires_at - Utc::now())
        .to_std()
        .unwrap_or_else(|_| StdDuration::from_secs(0));
    let expiry_sleep = tokio::time::sleep(lifetime);
    tokio::pin!(expiry_sleep);

    let idle_sleep = tokio::time::sleep(WEBSSH_IDLE_TIMEOUT);
    tokio::pin!(idle_sleep);

    // Check revocation once before entering select! in case the token was revoked during pairing.
    if *cancel_rx.borrow() {
        send_ws_error(&mut browser, "revoked", "SSH access token revoked").await;
        let _ = agent.send(Message::Close(None)).await;
        return;
    }

    loop {
        tokio::select! {
            biased;
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    send_ws_error(&mut browser, "revoked", "SSH access token revoked").await;
                    let _ = agent.send(Message::Close(None)).await;
                    break;
                }
            }
            _ = &mut expiry_sleep => {
                send_ws_error(&mut browser, "expired", "SSH access token expired").await;
                let _ = agent.send(Message::Close(None)).await;
                break;
            }
            _ = &mut idle_sleep => {
                send_ws_error(&mut browser, "idle_timeout", "WebSSH session timed out due to inactivity").await;
                let _ = agent.send(Message::Close(None)).await;
                break;
            }
            frame = browser.next() => {
                match frame {
                    Some(Ok(Message::Binary(data))) => {
                        idle_sleep.as_mut().reset(tokio::time::Instant::now() + WEBSSH_IDLE_TIMEOUT);
                        if agent.send(Message::Binary(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        idle_sleep.as_mut().reset(tokio::time::Instant::now() + WEBSSH_IDLE_TIMEOUT);
                        if let Some(control) = sanitize_browser_control_frame(&text) {
                            if agent.send(Message::Text(control)).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        let _ = browser.send(Message::Pong(payload)).await;
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                        let _ = agent.send(Message::Close(None)).await;
                        break;
                    }
                }
            }
            frame = agent.next() => {
                match frame {
                    Some(Ok(Message::Binary(data))) => {
                        idle_sleep.as_mut().reset(tokio::time::Instant::now() + WEBSSH_IDLE_TIMEOUT);
                        if browser.send(Message::Binary(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        if let Some(event) = sanitize_agent_event_frame(&text) {
                            if browser.send(Message::Text(event)).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        let _ = agent.send(Message::Pong(payload)).await;
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                        let _ = browser.send(Message::Close(None)).await;
                        break;
                    }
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

/// Target desktop outbound WebSocket endpoint (`/v1/mdns-ssh/agent-ws`).
/// Native-only: requests carrying an `Origin` header are unconditionally rejected.
pub(super) async fn agent_ws(
    State(state): State<AppState>,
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
    install_proof: String,
    session_id: Uuid,
    agent_ticket: String,
}

async fn handle_agent_socket(state: AppState, mut socket: WebSocket) {
    let first = match tokio::time::timeout(WEBSSH_AUTH_TIMEOUT, socket.next()).await {
        Ok(Some(Ok(Message::Text(text)))) => text,
        _ => {
            let _ = socket.send(Message::Close(None)).await;
            return;
        }
    };
    let Ok(auth): Result<AgentAuthMessage, _> = serde_json::from_str(&first) else {
        let _ = socket.send(Message::Close(None)).await;
        return;
    };
    if auth.kind != "authenticate_webssh_agent"
        || validate_device_id(&auth.device_id).is_err()
        || validate_install_proof(&auth.install_proof).is_err()
        || auth.agent_ticket.len() < 16
        || auth.agent_ticket.len() > 256
    {
        let _ = socket.send(Message::Close(None)).await;
        return;
    }

    let stored: Option<(String,)> = sqlx::query_as::query_as(
        "SELECT install_proof_hash FROM devices WHERE id=$1 AND status='active'",
    )
    .bind(&auth.device_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    let Some((stored_hash,)) = stored else {
        let _ = socket.send(Message::Close(None)).await;
        return;
    };
    if !verify_secret(&auth.install_proof, &stored_hash) {
        let _ = socket.send(Message::Close(None)).await;
        return;
    }

    let ticket_hash = token_hash(&auth.agent_ticket);
    if let Err((mut returned, _)) = state
        .webssh_hub
        .complete_pending(auth.session_id, &auth.device_id, &ticket_hash, socket)
        .await
    {
        let _ = returned.send(Message::Close(None)).await;
    }
}

#[derive(Deserialize)]
struct RelayAdmitSshGatewayRequest {
    session_id: Uuid,
    agent_ticket: String,
    ssh_user: String,
    peer_ip: String,
}

#[derive(Deserialize)]
struct RelayAdmitWebSshRequest {
    session_id: Uuid,
    agent_ticket: String,
    raw_token: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    cols: Option<u16>,
    #[serde(default)]
    rows: Option<u16>,
    peer_ip: String,
}

/// Control-plane admission endpoint called by an authenticated `aixnn-opaque-relay` node
/// when an external SSH client connects to the relay's zero-install TCP SSH gateway (`POST /v1/internal/relay/ssh-gateway/admit`).
/// Validates the token & rate limits, wakes the target device with the relay's own `agent_ws_url`,
/// and leaves 100% of terminal/SSH byte streaming on the relay edge node. The relay
/// authenticates as infrastructure, not as an account acting on the target.
pub(super) async fn relay_admit_ssh_gateway(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult<Json<Value>> {
    if body.len() > 8 * 1024 {
        return Err(ApiError::BadRequest("request payload too large"));
    }
    let relay = crate::relay_registry::authenticate_relay_request(
        &state,
        &headers,
        "POST",
        "/v1/internal/relay/ssh-gateway/admit",
        &body,
    )
    .await?;

    let req: RelayAdmitSshGatewayRequest =
        serde_json::from_slice(&body).map_err(|_| ApiError::BadRequest("invalid JSON payload"))?;
    if !(16..=256).contains(&req.agent_ticket.len()) || req.peer_ip.trim().is_empty() || req.peer_ip.len() > 64 {
        return Err(ApiError::BadRequest("invalid relay ssh admission fields"));
    }
    let Some(parsed) = crate::ssh_gateway::parse_gateway_ssh_user(&req.ssh_user) else {
        return Err(ApiError::Unauthorized);
    };

    rate_limit(
        &state.db,
        "mdns-ssh-gateway-ip",
        req.peer_ip.trim(),
        60,
        Duration::minutes(15),
    )
    .await?;
    let digest = token_hash(&parsed.raw_token);
    rate_limit(
        &state.db,
        "mdns-ssh-gateway-token",
        &digest,
        30,
        Duration::minutes(15),
    )
    .await?;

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
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;

    let Some((token_id, device_id, allowed_username, expires_at)) = row else {
        return Err(ApiError::Unauthorized);
    };

    if let Some(expected) = allowed_username.as_deref() {
        if parsed.requested_username.as_deref() != Some(expected) {
            return Err(ApiError::Unauthorized);
        }
    }

    let mut tx = begin_gateway_admission(&state.db, &device_id, token_id).await?;
    // 下行携带该 Relay 自身对应的 agent_ws_url，使目标端直连边缘节点，不再经由主控制面传输终端字节流。
    let sent = state
        .signaling
        .send_device(
            &device_id,
            json!({
                "type": "ssh_gateway_offer",
                "session_id": req.session_id,
                "agent_ticket": req.agent_ticket,
                "token_id": token_id,
                "allowed_username": allowed_username,
                "expires_at": expires_at,
                "agent_ws_url": relay.agent_ws_url,
            }),
        )
        .await;
    if !sent {
        return Err(ApiError::ConnectionConflict("device_offline"));
    }

    let effective_username = parsed
        .requested_username
        .as_deref()
        .or(allowed_username.as_deref())
        .unwrap_or("aixnn")
        .to_owned();

    sqlx::query::query("UPDATE device_ssh_access_tokens SET last_used_at=now() WHERE id=$1")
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
            "session_id": req.session_id,
            "username": effective_username,
            "peer_ip": req.peer_ip.trim(),
            "relay_node_id": relay.id,
            "relay_name": relay.name,
        }),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;

    Ok(Json(json!({
        "token_id": token_id,
        "device_id": device_id,
        "effective_username": effective_username,
        "allowed_username": allowed_username,
        "expires_at": expires_at,
    })))
}

/// Control-plane admission endpoint called by an authenticated `aixnn-opaque-relay` node
/// when a browser connects to WebSSH on the relay (`POST /v1/internal/relay/webssh/admit`).
/// This clientless path authenticates the browser with the share token only.
pub(super) async fn relay_admit_webssh(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult<Json<Value>> {
    if body.len() > 8 * 1024 {
        return Err(ApiError::BadRequest("request payload too large"));
    }
    let relay = crate::relay_registry::authenticate_relay_request(
        &state,
        &headers,
        "POST",
        "/v1/internal/relay/webssh/admit",
        &body,
    )
    .await?;

    let req: RelayAdmitWebSshRequest =
        serde_json::from_slice(&body).map_err(|_| ApiError::BadRequest("invalid JSON payload"))?;
    if !(16..=256).contains(&req.agent_ticket.len()) || req.peer_ip.trim().is_empty() || req.peer_ip.len() > 64 {
        return Err(ApiError::BadRequest("invalid relay webssh admission fields"));
    }
    let Some(token) = normalize_raw_ssh_token(&req.raw_token) else {
        return Err(ApiError::Unauthorized);
    };

    let digest = token_hash(&token);
    rate_limit(
        &state.db,
        "mdns-webssh-connect",
        &digest,
        30,
        Duration::minutes(15),
    )
    .await?;

    let row: Option<(Uuid, String, String, String, Option<String>, DateTime<Utc>, bool)> =
        sqlx::query_as::query_as(
            "SELECT t.id, t.device_id, t.label, CASE WHEN length(trim(d.display_name)) > 0 THEN d.display_name ELSE 'AIXNN Device' END,
                    t.allowed_username, t.expires_at,
                    EXISTS (SELECT 1 FROM account_primary_devices p WHERE p.account_id=d.owner_account_id)
             FROM device_ssh_access_tokens t
             JOIN devices d ON d.id = t.device_id
             WHERE t.token_hash=$1
               AND t.revoked_at IS NULL
               AND t.expires_at > now()
               AND t.allow_web_ssh = TRUE
               AND d.status = 'active'",
        )
        .bind(&digest)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| ApiError::Internal)?;

    let Some((
        token_id,
        device_id,
        label,
        device_name,
        allowed_username,
        expires_at,
        owner_has_primary,
    )) = row
    else {
        return Err(ApiError::Unauthorized);
    };
    require_accountless_ssh_admission(owner_has_primary)?;

    let username = req.username.trim();
    if let Some(expected) = allowed_username.as_deref() {
        if username != expected {
            return Err(ApiError::Forbidden);
        }
    }

    let cols = req.cols.unwrap_or(120).clamp(2, 500);
    let rows = req.rows.unwrap_or(36).clamp(2, 500);
    let mut tx = begin_ssh_admission(&state.db, &device_id, None).await?;
    let sent = state
        .signaling
        .send_device(
            &device_id,
            json!({
                "type": "webssh_offer",
                "session_id": req.session_id,
                "agent_ticket": req.agent_ticket,
                "token_id": token_id,
                "username": username,
                "cols": cols,
                "rows": rows,
                "expires_at": expires_at,
                "agent_ws_url": relay.agent_ws_url,
            }),
        )
        .await;
    if !sent {
        return Err(ApiError::ConnectionConflict("device_offline"));
    }

    sqlx::query::query("UPDATE device_ssh_access_tokens SET last_used_at=now() WHERE id=$1")
        .bind(token_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    audit_tx(
        &mut tx,
        None,
        Some(&device_id),
        "mdns_ssh.web_connected",
        json!({
            "token_id": token_id,
            "session_id": req.session_id,
            "username": username,
            "peer_ip": req.peer_ip.trim(),
            "relay_node_id": relay.id,
            "relay_name": relay.name,
        }),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;

    Ok(Json(json!({
        "token_id": token_id,
        "device_id": device_id,
        "label": label,
        "device_name": device_name,
        "expires_at": expires_at,
    })))
}

/// Long-lived native WebSocket stream (`GET /v1/internal/relay/events-ws`) pushing real-time
/// revocation and update commands to HMAC-authenticated `aixnn-opaque-relay` nodes while
/// ingesting `relay_hello` and `relay_update_status` reports for `/aixadmin`.
pub(super) async fn relay_events_ws(
    State(state): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if headers.contains_key(ORIGIN) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let relay = match crate::relay_registry::authenticate_relay_request(
        &state,
        &headers,
        "GET",
        "/v1/internal/relay/events-ws",
        &[],
    )
    .await
    {
        Ok(relay) => relay,
        Err(err) => return err.into_response(),
    };
    let rx = state.webssh_hub.subscribe_revocations();
    ws.max_frame_size(16 * 1024)
        .max_message_size(16 * 1024)
        .on_upgrade(move |socket| pump_relay_events_ws(state, relay.id, socket, rx))
}

async fn handle_incoming_relay_status(state: &AppState, node_id: Uuid, text: &str) {
    if text.len() > 4096 {
        return;
    }
    let Ok(parsed) = serde_json::from_str::<Value>(text) else {
        return;
    };
    match parsed.get("type").and_then(Value::as_str) {
        Some("relay_hello") => {
            let Some(version) = parsed
                .get("version")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty() && v.len() <= 64)
            else {
                return;
            };
            let platform = parsed
                .get("platform")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|p| !p.is_empty() && p.len() <= 64)
                .unwrap_or("unknown");
            let ssh_gateway_enabled = parsed
                .get("ssh_gateway_enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let self_update_supported = parsed
                .get("self_update_supported")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let started_at = parsed
                .get("started_at")
                .and_then(Value::as_str)
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.with_timezone(&Utc));
            state
                .relay_runtime
                .record_hello(
                    node_id,
                    version.to_owned(),
                    platform.to_owned(),
                    ssh_gateway_enabled,
                    self_update_supported,
                    started_at,
                )
                .await;
        }
        Some("relay_update_status") => {
            let Some(state_name) = parsed
                .get("state")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| {
                    matches!(
                        *s,
                        "queued"
                            | "downloading"
                            | "verifying"
                            | "restarting"
                            | "up_to_date"
                            | "failed"
                            | "idle"
                    )
                })
            else {
                return;
            };
            let target_version = parsed
                .get("target_version")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty() && v.len() <= 64)
                .map(str::to_owned);
            let message = parsed
                .get("message")
                .and_then(Value::as_str)
                .map(|m| m.chars().take(240).collect::<String>());
            state
                .relay_runtime
                .record_update_status(node_id, state_name.to_owned(), target_version, message)
                .await;
        }
        _ => {}
    }
}

async fn pump_relay_events_ws(
    state: AppState,
    node_id: Uuid,
    mut socket: WebSocket,
    mut rx: broadcast::Receiver<String>,
) {
    let (conn_id, mut cmd_rx) = state.relay_runtime.register_connection(node_id).await;
    let mut ping_interval = tokio::time::interval(StdDuration::from_secs(25));
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // 跳过构造时刻立即触发的第一次 tick，按真实 25 秒间隔发送保活 Ping。
    ping_interval.tick().await;

    loop {
        tokio::select! {
            biased;
            event = rx.recv() => match event {
                Ok(text) => {
                    if socket.send(WsMessage::Text(text)).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            },
            cmd = cmd_rx.recv() => match cmd {
                Some(text) => {
                    if socket.send(WsMessage::Text(text)).await.is_err() {
                        break;
                    }
                }
                None => break,
            },
            _ = ping_interval.tick() => {
                if socket.send(WsMessage::Ping(Vec::new())).await.is_err() {
                    break;
                }
            }
            incoming = socket.next() => match incoming {
                Some(Ok(WsMessage::Ping(payload))) => {
                    if socket.send(WsMessage::Pong(payload)).await.is_err() {
                        break;
                    }
                }
                Some(Ok(WsMessage::Text(text))) => {
                    handle_incoming_relay_status(&state, node_id, &text).await;
                }
                Some(Ok(WsMessage::Pong(_))) | Some(Ok(WsMessage::Binary(_))) => {}
                Some(Ok(WsMessage::Close(_))) | Some(Err(_)) | None => break,
            }
        }
    }
    state.relay_runtime.disconnect(node_id, conn_id).await;
    let _ = socket.send(WsMessage::Close(None)).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn token_expiry_and_optional_label_are_explicit() {
        assert_eq!(token_label("   ").unwrap(), "SSH");
        assert_eq!(token_label("  Muse  ").unwrap(), "Muse");
        assert!(token_label(&"字".repeat(27)).is_err());
        for seconds in [-1, 0, 59, 2592001, i64::MAX] {
            assert!(token_expiry(seconds, false).is_err());
        }
        for seconds in [60, 3600, 2592000] {
            assert!(token_expiry(seconds, false).is_ok());
            assert!(token_expiry(seconds, true).is_err());
        }
        assert_eq!(
            json!(token_expiry(0, true).unwrap()),
            "9999-12-31T23:59:59Z"
        );
    }

    #[test]
    fn web_and_ctun_require_cross_account_authentication_for_protected_targets() {
        let owner = Uuid::new_v4();
        let other = Uuid::new_v4();
        let protocol_error = crate::primary_device::protocol_required().to_string();
        for owner_has_primary in [false, true] {
            let error =
                require_ssh_admission(Some(owner), Some(owner), owner_has_primary).unwrap_err();
            assert_eq!(error.to_string(), protocol_error);
            assert!(require_ssh_admission(Some(other), Some(owner), owner_has_primary).is_ok());
        }
        assert_eq!(
            require_ssh_admission(None, Some(owner), true)
                .unwrap_err()
                .to_string(),
            protocol_error
        );
        assert_eq!(
            require_accountless_ssh_admission(true)
                .unwrap_err()
                .to_string(),
            protocol_error
        );
        assert!(require_ssh_admission(None, Some(owner), false).is_ok());
        assert!(require_ssh_admission(None, None, false).is_ok());
        assert!(require_ssh_admission(Some(owner), None, false).is_ok());
    }

    #[tokio::test]
    #[ignore = "requires a disposable DATABASE_URL PostgreSQL with backend migrations applied"]
    async fn accountless_ssh_admission_waits_for_first_primary_selection() {
        let db = PgPool::connect(&std::env::var("DATABASE_URL").unwrap())
            .await
            .unwrap();
        let owner = Uuid::new_v4();
        let make_id = || format!("{:012}", Uuid::new_v4().as_u128() % 1_000_000_000_000);
        let (target, primary) = (make_id(), make_id());
        sqlx::query::query("INSERT INTO accounts(id,email,password_hash) VALUES($1,$2,'test')")
            .bind(owner)
            .bind(format!("ssh-primary-test-{owner}@example.test"))
            .execute(&db)
            .await
            .unwrap();
        for device in [&target, &primary] {
            sqlx::query::query(
                "INSERT INTO devices(id,owner_account_id,install_proof_hash,status)
                 VALUES($1,$2,'test','active')",
            )
            .bind(device)
            .bind(owner)
            .execute(&db)
            .await
            .unwrap();
        }

        let mut selection = db.begin().await.unwrap();
        sqlx::query::query("SELECT id FROM devices WHERE id=$1 FOR UPDATE")
            .bind(&primary)
            .execute(&mut *selection)
            .await
            .unwrap();
        crate::primary_device::lock_account(&mut selection, owner).await.unwrap();
        sqlx::query::query(
            "INSERT INTO account_primary_devices(account_id,device_id,device_epoch,generation)
             VALUES($1,$2,1,1)",
        )
        .bind(owner)
        .bind(&primary)
        .execute(&mut *selection)
        .await
        .unwrap();

        // The SSH target is not the device being designated primary, so only the
        // shared account lock can order this admission against the selection.
        let admission = begin_ssh_admission(&db, &target, None);
        tokio::pin!(admission);
        assert!(tokio::time::timeout(StdDuration::from_millis(100), &mut admission)
            .await
            .is_err());
        selection.commit().await.unwrap();
        assert!(matches!(
            tokio::time::timeout(StdDuration::from_secs(5), admission).await.unwrap(),
            Err(ApiError::ConnectionConflict("approval_protocol_required"))
        ));

        // The same protected account can issue a native OpenSSH grant.
        let mut state = crate::tests::test_app_state();
        state.db = db.clone();
        let secret = Uuid::new_v4().to_string();
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, format!("Bearer {secret}").parse().unwrap());
        sqlx::query::query("UPDATE accounts SET email_verified_at=now() WHERE id=$1")
            .bind(owner)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query::query(
            "INSERT INTO sessions(token_hash,account_id,expires_at) VALUES($1,$2,now()+interval '1 hour')",
        )
        .bind(token_hash(&secret)).bind(owner).execute(&db).await.unwrap();
        let issue = |body| {
            create_token(
                State(state.clone()),
                headers.clone(),
                Path(target.clone()),
                Json(serde_json::from_value(body).unwrap()),
            )
        };
        assert!(matches!(
            issue(json!({"expires_in_seconds": 60, "allow_native_ssh": false})).await,
            Err(ApiError::ConnectionConflict("web_ssh_primary_unsupported"))
        ));
        let Json(grant) = issue(json!({"expires_in_seconds": 0, "never_expires": true}))
            .await
            .unwrap();
        let id = grant.token_info.id;
        assert!(grant.token_info.allow_native_ssh);
        assert!(!grant.token_info.allow_web_ssh);
        assert!(grant.web_url.is_empty());
        assert!(grant
            .direct_ssh_command
            .contains(&format!("mdns-{}@", grant.token)));
        assert!(grant.token_info.allowed_username.is_none());
        let tx = begin_gateway_admission(&db, &target, id).await.unwrap();
        finish_ssh_admission(tx).await.unwrap();
        assert!(begin_gateway_admission(&db, &primary, id).await.is_err());
        let rename = |device: &str| {
            update_token_label(
                State(state.clone()),
                headers.clone(),
                Path((device.to_owned(), id)),
                Json(UpdateTokenLabel {
                    label: " Muse ".into(),
                }),
            )
        };
        assert!(rename(&primary).await.is_err());
        rename(&target).await.unwrap();
        let Json(tokens) = list_tokens(State(state.clone()), headers.clone(), Path(target.clone()))
            .await
            .unwrap();
        assert_eq!(tokens[0].label, "Muse");
        assert_eq!(tokens[0].id, id);
        assert_eq!(tokens[0].expires_at, token_expiry(0, true).unwrap());
        revoke_token(
            State(state.clone()),
            headers.clone(),
            Path((target.clone(), id)),
        )
        .await
        .unwrap();
        assert!(begin_gateway_admission(&db, &target, id).await.is_err());
        assert!(rename(&target).await.is_err());

        sqlx::query::query("DELETE FROM devices WHERE id=$1 OR id=$2")
            .bind(&target)
            .bind(&primary)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query::query("DELETE FROM accounts WHERE id=$1")
            .bind(owner)
            .execute(&db)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn malformed_account_credentials_are_not_bearer_only() {
        let db = PgPoolOptions::new().connect_lazy_with(PgConnectOptions::new());
        let mut headers = HeaderMap::new();
        assert_eq!(
            optional_authenticated_account(&db, &headers).await.unwrap(),
            None
        );
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Basic invalid"));
        assert!(matches!(
            optional_authenticated_account(&db, &headers).await,
            Err(ApiError::Unauthorized)
        ));
        headers.append(AUTHORIZATION, HeaderValue::from_static("Bearer some-token"));
        assert!(matches!(
            optional_authenticated_account(&db, &headers).await,
            Err(ApiError::Unauthorized)
        ));
    }

    #[test]
    fn extracts_mdns_tokens_from_valid_hosts_only() {
        let tok = "abcdef1234567890abcdef1234567890";
        assert_eq!(
            extract_mdns_token_from_host(&format!("mdns-{tok}.aixnn.com")),
            Some(tok.to_owned())
        );
        assert_eq!(
            extract_mdns_token_from_host(&format!("MDNS_{tok}.aixnn.com:443.")),
            Some(tok.to_owned())
        );
        assert_eq!(extract_mdns_token_from_host("954162703.aixnn.com"), None);
        assert_eq!(extract_mdns_token_from_host("mdns-short.aixnn.com"), None);
        assert_eq!(extract_mdns_token_from_host("mdns-bad$char0123456789.aixnn.com"), None);
        assert_eq!(extract_mdns_token_from_host(&format!("mdns-{tok}")), None);
    }

    #[test]
    fn validates_allowed_usernames() {
        assert_eq!(validate_allowed_username(None).unwrap(), None);
        assert_eq!(validate_allowed_username(Some("   ")).unwrap(), None);
        assert_eq!(
            validate_allowed_username(Some("alice_dev-01.ops")).unwrap(),
            Some("alice_dev-01.ops".into())
        );
        assert!(validate_allowed_username(Some("alice@aixnn.com")).is_err());
        assert!(validate_allowed_username(Some("bad user")).is_err());
        assert!(validate_allowed_username(Some(&"a".repeat(65))).is_err());
    }

    #[test]
    fn sanitizes_browser_and_agent_control_frames() {
        assert_eq!(
            sanitize_browser_control_frame(r#"{"type":"resize","cols":1000,"rows":1}"#).as_deref(),
            Some(r#"{"cols":500,"rows":2,"type":"resize"}"#)
        );
        assert_eq!(sanitize_browser_control_frame(r#"{"type":"exec","cmd":"ls"}"#), None);
        assert!(sanitize_agent_event_frame(r#"{"type":"exit","code":0}"#).is_some());
        assert_eq!(sanitize_agent_event_frame(r#"{"type":"other"}"#), None);
    }

    #[tokio::test]
    async fn webssh_hub_tracks_revocation_and_limits() {
        let hub = WebSshHub::default();
        let mut revoke_rx = hub.subscribe_revocations();
        let token_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();
        let _rx = hub
            .register_pending(session_id, "954162703".into(), token_id, "hash1".into())
            .await
            .unwrap();

        // Simulate active handle insertion to test token & device revocation signals.
        let (cancel_tx, cancel_rx) = watch::channel(false);
        hub.inner.lock().await.active.insert(
            session_id,
            ActiveWebSshHandle {
                token_id,
                device_id: "954162703".into(),
                cancel: cancel_tx,
            },
        );
        assert!(!*cancel_rx.borrow());
        hub.revoke_token(token_id).await;
        assert!(*cancel_rx.borrow());
        let broadcast_event: Value = serde_json::from_str(&revoke_rx.recv().await.unwrap()).unwrap();
        assert_eq!(broadcast_event["type"], "revoke_token");
        assert_eq!(broadcast_event["token_id"], token_id.to_string());

        // Per-device limit rejects the 9th session when 8 already exist.
        let hub_limited = WebSshHub::default();
        let mut device_revoke_rx = hub_limited.subscribe_revocations();
        let other_token = Uuid::new_v4();
        let mut _receivers = Vec::new();
        for i in 0..MAX_WEBSSH_SESSIONS_PER_DEVICE {
            let rx = hub_limited
                .register_pending(Uuid::new_v4(), "954162703".into(), other_token, format!("h{i}"))
                .await
                .unwrap();
            _receivers.push(rx);
        }
        assert!(hub_limited
            .register_pending(Uuid::new_v4(), "954162703".into(), other_token, "h_over".into())
            .await
            .is_err());

        hub_limited.revoke_device("954162703").await;
        let device_event: Value =
            serde_json::from_str(&device_revoke_rx.recv().await.unwrap()).unwrap();
        assert_eq!(device_event["type"], "revoke_device");
        assert_eq!(device_event["device_id"], "954162703");
        assert!(hub_limited
            .register_pending(Uuid::new_v4(), "954162703".into(), other_token, "h_after".into())
            .await
            .is_ok());
    }
}
