//! Configurable, remote control-plane boundary.
//!
//! Account sessions may be saved in the OS credential vault. Bearers never
//! reach the webview, plaintext files, errors or audit output.
use crate::direct_offer_agent::DeviceWssCredentials;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Duration, Utc};
use reqwest::{Client, Method, StatusCode, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;

// The proof is never returned to the webview, logged, or supplied by IPC.
struct LocalInstallation {
    pub device_id: String,
    pub proof: String,
}

const PRIMARY_PENDING: &str = "Waiting for primary device approval";
const PRIMARY_DENIED: &str = "Your primary device declined this connection. Try again after the decision expires.";
const PRIMARY_EXPIRED: &str = "The primary device approval request expired or was withdrawn.";

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PrimaryDeviceDecision {
    ApproveAlways,
    ApproveOnce,
    Deny,
    Revoke,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct PrimaryDeviceStatus {
    primary_device_id: Option<String>,
    primary_device_name: Option<String>,
    is_primary: bool,
    eligible: bool,
    password_configured: bool,
    totp_enabled: bool,
    devices: Vec<PrimaryDeviceChoice>,
    requests: Vec<PrimaryDeviceRequest>,
}

#[derive(Serialize, Deserialize)]
struct PrimaryDeviceChoice {
    device_id: String,
    display_name: String,
    platform: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct PrimaryDeviceRequest {
    id: String,
    source_device_id: String,
    source_display_name: String,
    target_device_id: String,
    target_display_name: String,
    state: String,
    expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    one_time: bool,
    scope: PrimaryDeviceScope,
}

#[derive(Serialize, Deserialize)]
struct PrimaryDeviceScope {
    capability: String,
    requested_tool: Option<String>,
}

#[derive(Deserialize)]
struct PrimaryRequestStatusWire {
    request_id: Option<String>,
    state: String,
}

// A one-time invitation and a durable approval may have identical endpoints.
// Pin the first live request ID so replacement requests cannot resume an old attempt.
struct ApprovalWait<'a> {
    source: &'a str,
    target: &'a str,
    capability: &'a str,
    tool: Option<&'a str>,
    id: Option<String>,
}

impl ApprovalWait<'_> {
    /// 与后端 `primary_device::scope` 保持一致，对 capability 与 requested_tool 做去空白与小写归一化。
    fn normalized_scope(&self) -> (String, Option<String>) {
        let capability = self.capability.trim().to_ascii_lowercase();
        let tool = self.tool.map(|value| {
            match value.trim().to_ascii_lowercase().as_str() {
                "ai" | "ai_share" => "ai_share".to_owned(),
                "control_mcp" | "aix_control" => "aix_control".to_owned(),
                "voice" | "microphone" => "microphone".to_owned(),
                other => other.to_owned(),
            }
        });
        (capability, tool)
    }

    fn apply_status(&mut self, request_id: Option<String>, state: &str) -> Result<bool, String> {
        if let (Some(pinned), Some(returned)) = (self.id.as_deref(), request_id.as_deref()) {
            if pinned != returned {
                return Err(PRIMARY_EXPIRED.into());
            }
        }
        match state {
            "pending" => {
                if let Some(id) = request_id {
                    self.id.get_or_insert(id);
                }
                Ok(false)
            }
            "approved" => Ok(true),
            "denied" => Err(PRIMARY_DENIED.into()),
            _ => Err(PRIMARY_EXPIRED.into()),
        }
    }

    fn approved(&mut self, requests: &[PrimaryDeviceRequest]) -> Result<bool, String> {
        let (capability, tool) = self.normalized_scope();
        let current = requests
            .iter()
            .find(|r| {
                !r.one_time
                    && r.source_device_id == self.source
                    && r.target_device_id == self.target
                    && r.scope.capability.trim().eq_ignore_ascii_case(&capability)
                    && r.scope
                        .requested_tool
                        .as_deref()
                        .map(|value| value.trim().to_ascii_lowercase())
                        == tool
                    && self.id.as_ref().is_none_or(|id| id == &r.id)
            })
            .ok_or(PRIMARY_EXPIRED)?;
        self.apply_status(Some(current.id.clone()), current.state.as_str())
    }
}

fn is_transient_gateway_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT
    )
}

/// 仅对只读请求或服务端语义幂等的控制平面 POST 启用短退避重试，避免非幂等写请求因重试造成重复副作用。
fn is_retryable_control_plane_request(method: &Method, path: &str) -> bool {
    if matches!(*method, Method::GET | Method::HEAD) {
        return true;
    }
    // Only read-only status queries may be replayed. A lost claim response
    // must be reconciled through the ownership list before another attempt.
    *method == Method::POST
        && matches!(
            path,
            "v1/me/primary-device/status" | "v1/device-control/requests/status"
        )
}

/// 区分审批轮询期间可退避重试的瞬时网络/服务抖动，与账号失效或鉴权失败等致命错误。
fn is_transient_poll_error(error: &str) -> bool {
    error == "Unable to reach the configured control plane"
        || error == response_error(StatusCode::TOO_MANY_REQUESTS)
        || error == response_error(StatusCode::INTERNAL_SERVER_ERROR)
        || error == response_error(StatusCode::BAD_GATEWAY)
        || error == response_error(StatusCode::SERVICE_UNAVAILABLE)
        || error == response_error(StatusCode::GATEWAY_TIMEOUT)
}

#[derive(Clone, Debug, Serialize)]
pub struct ControlPlaneConfig {
    pub base_url: String,
    pub authenticated: bool,
    pub account_id: Option<String>,
    pub email: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub token_storage: &'static str,
    pub local_owner_mismatch: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Health {
    pub status: String,
    pub service: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct RegistrationResult {
    pub account_id: String,
    pub expires_at: DateTime<Utc>,
    pub verification_token_available: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct SessionStatus {
    pub authenticated: bool,
    pub account_id: String,
    pub expires_at: Option<DateTime<Utc>>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountProfile {
    pub account_id: String,
    pub email: String,
    pub password_configured: bool,
    #[serde(default)]
    pub has_primary_device: bool,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LoginResult {
    Authenticated(SessionStatus),
    MfaRequired { expires_at: DateTime<Utc> },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MfaStatus {
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TotpEnrollment {
    pub enrollment_id: String,
    pub secret: String,
    pub otpauth_uri: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecoveryCodes {
    pub recovery_codes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GrantCreateRequest {
    pub subject_account_id: String,
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub starts_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub max_uses: Option<i32>,
    pub requires_local_confirmation: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TemporaryAccessCreateRequest {
    #[serde(default)]
    pub credential: Option<String>,
    pub kind: String,
    pub purpose: String,
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub until_revoked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_uses: Option<i32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteTemporaryAccess {
    pub id: String,
    pub device_id: String,
    pub kind: String,
    pub purpose: String,
    pub capabilities: Value,
    pub expires_at: DateTime<Utc>,
    pub max_uses: i32,
    #[serde(default)]
    pub until_revoked: bool,
    pub uses: i32,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TemporaryAccessCreated {
    pub access: RemoteTemporaryAccess,
    pub credential: String,
}

#[derive(Deserialize)]
struct InvitationWire {
    #[serde(flatten)]
    access: TemporaryAccessCreated,
    #[serde(default)]
    supports_explicit_target_confirmation: bool,
}

const UNSUPPORTED_EXPLICIT_CONSENT: &str =
    "This control plane cannot guarantee manual acceptance. Update it before requesting target approval.";

fn finish_device_invitation(
    invitation: InvitationWire,
    manual_confirmation: bool,
) -> Result<TemporaryAccessCreated, String> {
    if manual_confirmation && !invitation.supports_explicit_target_confirmation {
        return Err(UNSUPPORTED_EXPLICIT_CONSENT.into());
    }
    Ok(invitation.access)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TemporaryAccessVerification {
    pub access_id: String,
    pub capability: String,
    #[serde(default)]
    pub until_revoked: bool,
    pub remaining_uses: i32,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteGrant {
    pub id: String,
    pub issuer_account_id: String,
    pub subject_account_id: String,
    pub device_id: String,
    pub capabilities: Value,
    pub requires_local_confirmation: bool,
    pub starts_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub max_uses: Option<i32>,
    pub uses: i32,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteContactInvitation {
    pub id: String,
    pub inviter_account_id: String,
    pub invitee_account_id: String,
    pub status: String,
    pub expires_at: DateTime<Utc>,
    pub accepted_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteDevice {
    pub id: String,
    /// Preserves device form factor (e.g. `desktop`, `headless_cli`, `linux_headless`)
    /// so UI tool lists can omit GUI-only capabilities for windowless nodes.
    #[serde(default)]
    pub form_factor: Option<String>,
    /// 设备操作系统平台（`windows` / `macos` / `linux` / `android` / `ios`），用于在设备列表中渲染对应系统图标。
    #[serde(default)]
    pub platform: Option<String>,
    /// Older control planes omit advisory presence; absence must remain unknown.
    #[serde(default)]
    pub online: Option<bool>,
    /// Signaling can recover before the host republishes its endpoint.
    #[serde(default)]
    pub connection_ready: Option<bool>,
    pub display_name: String,
    pub status: String,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub claimed_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteContact {
    pub account_id: String,
    pub contact_account_id: String,
    pub note: String,
    pub group_name: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContactInvitationRequest {
    pub invitee_account_id: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContactUpdateRequest {
    pub note: Option<Option<String>>,
    pub group_name: Option<Option<String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteAuditEvent {
    pub id: String,
    pub actor_account_id: Option<String>,
    pub device_id: Option<String>,
    pub kind: String,
    pub detail: Value,
    pub occurred_at: DateTime<Utc>,
}

/// The browser-visible form of a derived session grant. `id` is an opaque
/// local handle, not the bearer artifact issued by the control plane.
#[derive(Clone, Debug, Serialize)]
pub struct RemoteSessionGrantState {
    pub id: String,
    pub expires_at: DateTime<Utc>,
    pub state: &'static str,
}
/// Browser-safe advisory state for a pending native-only direct endpoint.
/// It contains no candidate, certificate, fingerprint, proof, or token.
#[derive(Clone, Debug, Serialize)]
pub struct DirectEndpointReadinessState {
    pub state: &'static str,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IssueRemoteSessionGrantRequest {
    pub grant_id: String,
    pub device_id: String,
    pub capability: String,
    pub local_confirmation: bool,
    pub nonce: String,
}

struct PendingSessionGrant {
    token: String,
    access_grant_id: String,
    device_id: String,
    capability: String,
    nonce: String,
    expires_at: DateTime<Utc>,
}
/// Browser-safe metadata for a native-only TURN credential allocation. The
/// actual username, credential, and relay URLs never leave this module.
#[derive(Clone, Debug, Serialize)]
pub struct TurnCredentialState {
    pub id: String,
    pub expires_at: DateTime<Utc>,
    pub state: &'static str,
}

struct PendingTurnCredential {
    device_id: String,
    capability: String,
    access_grant_id: String,
    urls: Vec<String>,
    username: String,
    credential: String,
    expires_at: DateTime<Utc>,
}

fn legacy_compatible_endpoint_candidates(
    mut candidates: Vec<String>,
    legacy_candidate: Option<String>,
) -> Vec<String> {
    if candidates.is_empty() {
        if let Some(candidate) = legacy_candidate {
            candidates.push(candidate);
        }
    }
    candidates
}

pub(crate) fn require_remote_session_capability(capability: &str) -> Result<(), String> {
    if matches!(
        capability,
        "device.connect"
            | "ssh.terminal"
            | "sftp.read"
            | "sftp.write"
            | "port.forward"
            | "network.proxy"
            | "usb.control"
            | "screen.share"
            | "desktop.control"
            | "clipboard.read"
            | "clipboard.write"
    ) {
        Ok(())
    } else {
        Err("This capability is unavailable for remote sessions".into())
    }
}

#[derive(Clone)]
pub(crate) struct DirectEndpointMaterial {
    pub credential_scope: Option<(String, String)>,
    pub credential_kind: Option<String>,
    /// Control-plane-issued identity for this exact direct CTUN session. This
    /// is shared with the target-side direct offer; an address is never a
    /// session identity because endpoint candidates can change or be reused.
    pub direct_session_id: String,
    pub device_id: String,
    pub addresses: Vec<SocketAddr>,
    pub relay: Option<RelayEndpointMaterial>,
    /// 当客户端在刷新时携带 `active_relay_route`，控制平面返回针对该既有路由新签名的 Initiator 能力令牌。
    pub active_relay_registration: Option<String>,
    pub turn_candidate: Option<SocketAddr>,
    pub certificate_der: Vec<u8>,
    pub access_grant_id: String,
    pub nonce: String,
    pub capability: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct CreateDeviceSshTokenRequest {
    #[serde(default)]
    pub never_expires: bool,
    pub label: String,
    #[serde(default)]
    pub allowed_username: Option<String>,
    pub expires_in_seconds: i64,
    #[serde(default = "default_true")]
    pub allow_native_ssh: bool,
    #[serde(default = "default_true")]
    pub allow_web_ssh: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct DeviceSshTokenSummary {
    pub id: String,
    pub device_id: String,
    pub token_prefix: String,
    pub label: String,
    pub allowed_username: Option<String>,
    pub allow_native_ssh: bool,
    pub allow_web_ssh: bool,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct AccountDeviceSshTokenSummary {
    pub id: String,
    pub device_id: String,
    pub device_name: String,
    pub device_online: bool,
    pub platform: Option<String>,
    pub form_factor: Option<String>,
    pub token_prefix: String,
    pub label: String,
    pub allowed_username: Option<String>,
    pub allow_native_ssh: bool,
    pub allow_web_ssh: bool,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct DeviceSshTokenCreated {
    pub token_info: DeviceSshTokenSummary,
    pub token: String,
    pub magic_dns_host: String,
    pub ssh_command: String,
    #[serde(default)]
    pub direct_ssh_command: Option<String>,
    #[serde(default)]
    pub direct_ssh_host: Option<String>,
    #[serde(default)]
    pub direct_ssh_port: Option<u16>,
    #[serde(default)]
    pub client_ssh_command: Option<String>,
    pub web_url: String,
}

#[derive(Deserialize)]
struct MdnsSshConnectWire {
    device_id: String,
    endpoint: EndpointWire,
}

#[derive(Deserialize)]
struct EndpointWire {
    #[serde(default)]
    session_expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    credential_kind: Option<String>,
    direct_session_id: String,
    authorization_id: String,
    #[serde(default)]
    candidates: Vec<String>,
    #[serde(default)]
    candidate: Option<String>,
    certificate_der_b64: String,
    certificate_fingerprint: String,
    expires_at: DateTime<Utc>,
    relay_candidate: Option<String>,
    relay_route: Option<String>,
    relay_registration: Option<String>,
    #[serde(default)]
    active_relay_registration: Option<String>,
    relay_websocket_url: Option<String>,
    turn_candidate: Option<String>,
}

fn endpoint_material_from_wire(
    wire: EndpointWire,
    device_id: String,
    access_grant_id: String,
    nonce: String,
    capability: String,
    expected_authorization: Option<&str>,
) -> Result<DirectEndpointMaterial, String> {
    let candidates = legacy_compatible_endpoint_candidates(wire.candidates, wire.candidate);
    let addresses = candidates
        .iter()
        .map(|candidate| {
            validate_discovered_endpoint(
                candidate,
                &wire.certificate_der_b64,
                &wire.certificate_fingerprint,
                wire.expires_at,
            )
            .map(|(address, _)| address)
        })
        .collect::<Result<Vec<_>, _>>()?;
    if addresses.is_empty() {
        return Err("Control plane returned no direct candidates".into());
    }
    let (_, certificate_der) = validate_discovered_endpoint(
        &candidates[0],
        &wire.certificate_der_b64,
        &wire.certificate_fingerprint,
        wire.expires_at,
    )?;
    if !valid_direct_session_id(&wire.direct_session_id) {
        return Err("Control plane returned invalid direct session identity".into());
    }
    if let Some(expected) = expected_authorization {
        if wire.authorization_id != expected {
            return Err("Control plane returned an authorization identity mismatch".into());
        }
    } else if !valid_direct_session_id(&wire.authorization_id) {
        return Err("Control plane returned invalid temporary authorization identity".into());
    }
    if wire.relay_candidate.is_none() && wire.relay_websocket_url.is_some() {
        return Err("Control plane returned incomplete relay metadata".into());
    }
    let relay = match (
        wire.relay_candidate,
        wire.relay_route,
        wire.relay_registration,
    ) {
        (None, None, None) => None,
        (Some(candidate), Some(route), Some(registration)) => {
            crate::opaque_relay::validate_registration(&registration)
                .map_err(|_| "Control plane returned invalid relay registration".to_owned())?;
            Some(RelayEndpointMaterial {
                address: validate_relay_candidate(&candidate)?,
                route: validate_relay_route(&route)?,
                registration,
                websocket_url: validated_relay_websocket_url(wire.relay_websocket_url)?,
            })
        }
        _ => return Err("Control plane returned incomplete relay metadata".into()),
    };
    let turn_candidate = wire
        .turn_candidate
        .map(|candidate| validate_turn_candidate(&candidate))
        .transpose()?;
    // 若存在 `session_expires_at`（如 `device.connect` 9999 年持久会话哨兵），
    // 必须按同一校验规则解析会话有效期，避免端到端刷新丢失持久哨兵导致 `refreshed_material_preserves_session` 失败。
    let session_expiry = ControlPlaneClient::resolve_connect_session_expiry(
        &capability,
        wire.session_expires_at,
        wire.expires_at,
    )?;
    let active_relay_registration = wire
        .active_relay_registration
        .map(|registration| {
            crate::opaque_relay::validate_registration(&registration)
                .map(|_| registration)
                .map_err(|_| "Control plane returned invalid active relay registration".to_owned())
        })
        .transpose()?;
    Ok(DirectEndpointMaterial {
        credential_scope: None,
        credential_kind: None,
        direct_session_id: wire.direct_session_id,
        device_id,
        addresses,
        relay,
        active_relay_registration,
        turn_candidate,
        certificate_der,
        access_grant_id,
        nonce,
        capability,
        expires_at: session_expiry,
    })
}

#[derive(Clone)]
pub(crate) struct RelayEndpointMaterial {
    pub address: SocketAddr,
    pub route: String,
    pub registration: String,
    pub websocket_url: Option<String>,
}

#[derive(Clone)]
pub(crate) struct ManagedRelayAssignment {
    pub node_id: String,
    pub address: SocketAddr,
    pub websocket_url: Option<String>,
    pub registration: String,
    pub route: String,
    #[cfg(test)]
    pub expires_at: DateTime<Utc>,
}

pub(crate) struct DirectEndpointPublication<'a> {
    pub device_id: &'a str,
    pub candidates: &'a [String],
    pub certificate_der_b64: &'a str,
    pub certificate_fingerprint: &'a str,
    pub expires_at: DateTime<Utc>,
    pub relay: Option<(&'a str, &'a str)>,
    pub relay_node_id: Option<&'a str>,
    pub turn_candidate: Option<&'a str>,
    pub allow_public_candidates: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VirtualLan {
    pub id: String,
    pub name: String,
    pub cidr: String,
    pub owner_account_id: String,
    #[serde(default)]
    pub permanent: bool,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub membership_status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VirtualLanPeer {
    #[serde(default)]
    pub tunnel_connected: Option<bool>,
    pub device_id: String,
    pub virtual_ip: String,
    pub account_id: String,
    pub display_name: String,
}

/// 缓存当前登录账号名下的设备集合（按 account_id 隔离，避免切换账号后误判同账号设备）。
struct OwnedDeviceCache {
    account_id: String,
    fetched_at: std::time::Instant,
    device_ids: std::collections::HashSet<String>,
}

const OWNED_DEVICE_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(60);
const PRIMARY_DEVICE_SWITCH_MESSAGE: &str =
    "Switch to another primary device in Settings > Security before changing this device.";
pub(crate) const CREDENTIAL_REISSUE_MESSAGE: &str =
    "Generate a new code on the target device before connecting with this method.";

pub struct ControlPlaneClient {
    account_epoch: std::sync::Arc<std::sync::atomic::AtomicBool>,
    persist_session: bool,
    client: Client,
    base_url: Option<Url>,
    access_token: Option<String>,
    account_id: Option<String>,
    account_email: Option<String>,
    expires_at: Option<DateTime<Utc>>,
    pending_mfa_challenge: Option<String>,
    pending_email_signin: Option<(String, String)>,
    pending_session_grants: HashMap<String, PendingSessionGrant>,
    pending_turn_credentials: HashMap<String, PendingTurnCredential>,
    next_turn_credential: u64,
    /// Local identity comes from the native installation, never from IPC.
    local_device_id: Option<String>,
    /// Rust-only credentials used when publishing receiver presence/endpoints.
    device_install_proofs: HashMap<String, String>,
    // Keep the bootstrap proof separate. Only registration/presence may enable endpoints.
    #[cfg(target_os = "macos")]
    startup_installation: Option<LocalInstallation>,
    next_session_grant: u64,
    owned_device_cache: std::sync::Mutex<Option<OwnedDeviceCache>>,
}

fn control_plane_http_builder() -> reqwest::ClientBuilder {
    crate::tls::http_client_builder()
        // Never replay a credential-bearing POST at a redirect destination.
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(std::time::Duration::from_secs(5))
        // Avoid reusing sockets beyond the proxy idle timeout.
        .pool_idle_timeout(std::time::Duration::from_secs(30))
        .timeout(std::time::Duration::from_secs(30))
}

// A working IPv6 TCP handshake can still be followed by an immediate TLS
// reset. Try IPv4 on the middle attempt only. Keep the original host, trust
// store, proxy settings and final dual-stack attempt for IPv6-only networks.
fn ipv4_read_retry(method: &Method, url: &Url, attempt: usize, transport_failed: bool) -> Option<&'static Client> {
    if attempt != 1 || !transport_failed || !matches!(*method, Method::GET | Method::HEAD)
        || url.scheme() != "https" || url.host_str() != Some("aixnn.com")
    {
        return None;
    }
    static CLIENT: std::sync::OnceLock<Option<Client>> = std::sync::OnceLock::new();
    CLIENT.get_or_init(|| {
        control_plane_http_builder()
            .local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
            .build()
            .ok()
    }).as_ref()
}

impl Default for ControlPlaneClient {
    fn default() -> Self {
        let client = control_plane_http_builder()
            .build()
            .expect("initialize the origin-pinned control-plane HTTP client");
        Self::with_http_client(client)
    }
}

impl ControlPlaneClient {
    fn with_http_client(client: Client) -> Self {
        Self {
            account_epoch: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            persist_session: false,
            client,
            base_url: Url::parse(aixnn_node::DEFAULT_CONTROL_PLANE).ok(),
            access_token: None,
            account_id: None,
            account_email: None,
            expires_at: None,
            pending_mfa_challenge: None,
            pending_email_signin: None,
            pending_session_grants: HashMap::new(),
            pending_turn_credentials: HashMap::new(),
            next_turn_credential: 1,
            local_device_id: None,
            device_install_proofs: HashMap::new(),
            #[cfg(target_os = "macos")]
            startup_installation: None,
            next_session_grant: 1,
            owned_device_cache: std::sync::Mutex::new(None),
        }
    }

    pub fn with_saved_session() -> Self {
        Self::from_saved_session(crate::account_session::load().ok().flatten())
    }

    pub(crate) fn from_saved_session(saved: Option<crate::account_session::SavedSession>) -> Self {
        let mut client = Self {
            persist_session: true,
            ..Self::default()
        };
        if let Some(saved) = saved {
            if saved.is_valid_at(Utc::now()) {
                if let Ok(url) = validate_base_url(&saved.base_url) {
                    client.base_url = Some(url);
                    client.access_token = Some(saved.access_token);
                    client.account_id = Some(saved.account_id);
                    client.account_email = saved.email;
                    client.expires_at = Some(saved.expires_at);
                }
            } else {
                let _ = crate::account_session::delete();
            }
        }
        client
    }
    pub fn configure(&mut self, raw: &str) -> Result<ControlPlaneConfig, String> {
        let url = validate_base_url(raw)?;
        if self.base_url.as_ref() == Some(&url) {
            return Ok(self.config());
        }
        self.forget_saved_session()?;
        self.base_url = Some(url);
        self.clear_session();
        Ok(self.config())
    }

    pub fn config(&self) -> ControlPlaneConfig {
        ControlPlaneConfig {
            base_url: self
                .base_url
                .as_ref()
                .map(|url| url.as_str().trim_end_matches('/').to_owned())
                .unwrap_or_default(),
            authenticated: self.access_token.is_some()
                && self.expires_at.is_some_and(|expires| expires > Utc::now()),
            account_id: self.account_id.clone(),
            email: if self.access_token.is_some() {
                self.account_email.clone()
            } else {
                None
            },
            expires_at: self.expires_at,
            local_owner_mismatch: false,
            token_storage: "OS credential vault; cleared on sign-out, expiry or server change",
        }
    }

    fn invalidate_account_epoch(&mut self) {
        self.account_epoch
            .store(false, std::sync::atomic::Ordering::Release);
        self.account_epoch = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    }
    pub fn clear_session(&mut self) {
        self.invalidate_account_epoch();
        if self.persist_session {
            let _ = crate::account_session::delete();
        }
        self.access_token = None;
        self.account_id = None;
        self.account_email = None;
        self.expires_at = None;
        self.pending_mfa_challenge = None;
        self.pending_email_signin = None;
        self.pending_session_grants.clear();
        self.pending_turn_credentials.clear();
        self.device_install_proofs.clear();
        #[cfg(target_os = "macos")]
        self.startup_installation.take();
        // 清理同账号设备缓存，防止登出或切换控制平面后沿用旧账号的设备归属判定。
        if let Ok(mut cache) = self.owned_device_cache.lock() {
            *cache = None;
        }
    }
    pub fn forget_saved_session(&self) -> Result<(), String> {
        if self.persist_session {
            crate::account_session::delete()
        } else {
            Ok(())
        }
    }

    pub async fn health(&self) -> Result<Health, String> {
        self.request_empty(Method::GET, "healthz", None, false)
            .await?;
        Ok(Health {
            status: "healthy".into(),
            service: "aixnn-control-plane".into(),
        })
    }
    pub async fn register(
        &self,
        email: String,
        password: String,
    ) -> Result<RegistrationResult, String> {
        #[derive(Deserialize)]
        struct Wire {
            account_id: String,
            expires_at: DateTime<Utc>,
            verification_token: Option<String>,
        }
        let wire: Wire = self
            .request(
                Method::POST,
                "v1/auth/register",
                Some(json!({"email": email, "password": if password.is_empty() { None } else { Some(password) }})),
                false,
            )
            .await?;
        Ok(RegistrationResult {
            account_id: wire.account_id,
            expires_at: wire.expires_at,
            verification_token_available: wire.verification_token.is_some(),
        })
    }
    pub async fn verify(
        &self,
        token: String,
        password: Option<String>,
        check_only: bool,
    ) -> Result<(), String> {
        self.request_empty(
            Method::POST,
            "v1/auth/verify",
            Some(json!({"token": token, "password": password, "check_only": check_only})),
            false,
        )
        .await
    }
    pub async fn login(&mut self, email: String, password: String) -> Result<LoginResult, String> {
        self.pending_mfa_challenge = None;
        self.pending_email_signin = None;
        #[derive(Deserialize)]
        #[serde(tag = "status", rename_all = "snake_case")]
        enum Wire {
            Authenticated {
                access_token: String,
                account_id: String,
                expires_at: DateTime<Utc>,
            },
            MfaRequired {
                challenge_token: String,
                expires_at: DateTime<Utc>,
            },
        }
        let wire: Wire = self
            .request(
                Method::POST,
                "v1/auth/login",
                Some(json!({"email": email, "password": password})),
                false,
            )
            .await?;
        self.account_email = Some(email.trim().to_ascii_lowercase());
        match wire {
            Wire::Authenticated {
                access_token,
                account_id,
                expires_at,
            } => Ok(LoginResult::Authenticated(self.set_session(
                access_token,
                account_id,
                expires_at,
            )?)),
            Wire::MfaRequired {
                challenge_token,
                expires_at,
            } => {
                self.pending_mfa_challenge = Some(challenge_token);
                Ok(LoginResult::MfaRequired { expires_at })
            }
        }
    }
    pub async fn request_email_signin(&mut self, email: String) -> Result<DateTime<Utc>, String> {
        self.pending_mfa_challenge = None;
        #[derive(Deserialize)]
        struct Wire {
            challenge_id: String,
            expires_at: DateTime<Utc>,
        }
        self.pending_email_signin = None;
        let wire: Wire = self
            .request(
                Method::POST,
                "v1/auth/email-code",
                Some(json!({"email":email})),
                false,
            )
            .await?;
        self.pending_email_signin = Some((wire.challenge_id, email.trim().to_ascii_lowercase()));
        Ok(wire.expires_at)
    }
    pub async fn confirm_email_signin(&mut self, code: String) -> Result<LoginResult, String> {
        #[derive(Deserialize)]
        #[serde(tag = "status", rename_all = "snake_case")]
        enum Wire {
            Authenticated {
                access_token: String,
                account_id: String,
                expires_at: DateTime<Utc>,
            },
            MfaRequired {
                challenge_token: String,
                expires_at: DateTime<Utc>,
            },
        }
        let (challenge_id, email) = self
            .pending_email_signin
            .clone()
            .ok_or_else(|| "Request an email code before signing in".to_owned())?;
        let wire: Wire = self
            .request(
                Method::POST,
                "v1/auth/email-code/confirm",
                Some(json!({"challenge_id":challenge_id,"code":code})),
                false,
            )
            .await?;
        self.pending_email_signin = None;
        self.account_email = Some(email);
        match wire {
            Wire::Authenticated {
                access_token,
                account_id,
                expires_at,
            } => Ok(LoginResult::Authenticated(self.set_session(
                access_token,
                account_id,
                expires_at,
            )?)),
            Wire::MfaRequired {
                challenge_token,
                expires_at,
            } => {
                self.pending_mfa_challenge = Some(challenge_token);
                Ok(LoginResult::MfaRequired { expires_at })
            }
        }
    }
    pub async fn verify_mfa_challenge(&mut self, code: String) -> Result<SessionStatus, String> {
        #[derive(Deserialize)]
        struct Wire {
            access_token: String,
            account_id: String,
            expires_at: DateTime<Utc>,
        }
        let challenge_token = self
            .pending_mfa_challenge
            .clone()
            .ok_or_else(|| "Start sign-in before verifying MFA".to_owned())?;
        let wire: Wire = self
            .request(
                Method::POST,
                "v1/auth/mfa/challenge/verify",
                Some(json!({"challenge_token": challenge_token, "code": code})),
                false,
            )
            .await?;
        self.pending_mfa_challenge = None;
        self.set_session(wire.access_token, wire.account_id, wire.expires_at)
    }
    pub async fn request_password_reset(&self, email: String) -> Result<(), String> {
        self.request_empty(
            Method::POST,
            "v1/auth/password-reset",
            Some(json!({"email": email})),
            false,
        )
        .await
    }
    pub async fn confirm_password_reset(
        &mut self,
        token: String,
        password: String,
    ) -> Result<(), String> {
        self.request_empty(
            Method::POST,
            "v1/auth/password-reset/confirm",
            Some(json!({"token": token, "password": password})),
            false,
        )
        .await?;
        self.clear_session();
        Ok(())
    }
    pub async fn mfa_status(&self) -> Result<MfaStatus, String> {
        self.request(Method::GET, "v1/auth/mfa", None, true).await
    }
    pub async fn start_totp_enrollment(&self) -> Result<TotpEnrollment, String> {
        self.request(Method::POST, "v1/auth/mfa/totp/enroll", None, true)
            .await
    }
    pub async fn verify_totp_enrollment(
        &self,
        enrollment_id: String,
        code: String,
    ) -> Result<RecoveryCodes, String> {
        self.request(
            Method::POST,
            "v1/auth/mfa/totp/verify",
            Some(json!({"enrollment_id": enrollment_id, "code": code})),
            true,
        )
        .await
    }
    pub async fn disable_totp(&mut self, password: String, code: String) -> Result<(), String> {
        self.request_empty(
            Method::POST,
            "v1/auth/mfa/totp/disable",
            Some(json!({"password": password, "code": code})),
            true,
        )
        .await?;
        // The MFA endpoint revokes other sessions only. Revoke this one while
        // its bearer is still available; a network failure must be retryable.
        self.invalidate_account_epoch();
        self.logout().await.map_err(|_| {
            "MFA was disabled, but the current session could not be revoked. Retry sign-out."
                .to_owned()
        })
    }
    pub async fn rotate_recovery_codes(
        &self,
        password: String,
        code: String,
    ) -> Result<RecoveryCodes, String> {
        self.request(
            Method::POST,
            "v1/auth/mfa/recovery-codes/rotate",
            Some(json!({"password": password, "code": code})),
            true,
        )
        .await
    }

    fn set_session(
        &mut self,
        access_token: String,
        account_id: String,
        expires_at: DateTime<Utc>,
    ) -> Result<SessionStatus, String> {
        if self.persist_session {
            crate::account_session::save(&crate::account_session::SavedSession {
                base_url: self
                    .base_url
                    .as_ref()
                    .ok_or("Configure the account service first")?
                    .to_string(),
                access_token: access_token.clone(),
                account_id: account_id.clone(),
                email: self.account_email.clone(),
                expires_at,
            })?;
        }
        if self.account_id.as_deref() != Some(&account_id) {
            self.invalidate_account_epoch();
            if let Ok(mut cache) = self.owned_device_cache.lock() {
                *cache = None;
            }
        }
        self.access_token = Some(access_token);
        self.account_id = Some(account_id.clone());
        self.expires_at = Some(expires_at);
        Ok(SessionStatus {
            authenticated: true,
            account_id,
            expires_at: self.expires_at,
        })
    }
    pub async fn logout(&mut self) -> Result<(), String> {
        self.request_empty(Method::POST, "v1/auth/logout", None, true)
            .await?;
        self.clear_session();
        Ok(())
    }
    pub async fn account_profile(&mut self) -> Result<AccountProfile, String> {
        let result = self.fetch_account_profile().await;
        self.apply_account_profile(result)
    }

    pub(crate) async fn fetch_account_profile(&self) -> Result<AccountProfile, String> {
        self.request(Method::GET, "v1/auth/me", None, true).await
    }

    pub(crate) fn apply_account_profile(
        &mut self,
        result: Result<AccountProfile, String>,
    ) -> Result<AccountProfile, String> {
        match result {
            Ok(profile) => {
                if self.account_id.as_ref() != Some(&profile.account_id) {
                    self.invalidate_account_epoch();
                    if let Ok(mut cache) = self.owned_device_cache.lock() {
                        *cache = None;
                    }
                }
                self.account_id = Some(profile.account_id.clone());
                self.account_email = Some(profile.email.clone());
                self.expires_at = Some(profile.expires_at);
                Ok(profile)
            }
            Err(error) => {
                if error == response_error(StatusCode::UNAUTHORIZED) {
                    self.clear_session();
                }
                Err(error)
            }
        }
    }
    pub async fn set_initial_password(&self, password: String) -> Result<(), String> {
        self.request_empty(
            Method::POST,
            "v1/auth/password/initial",
            Some(json!({"password":password})),
            true,
        )
        .await
    }
    fn record_device_proof(&mut self, device_id: String, install_proof: String) {
        #[cfg(target_os = "macos")]
        if self.local_device_id.as_ref() == Some(&device_id) {
            self.startup_installation.take();
        }
        self.device_install_proofs.insert(device_id, install_proof);
    }

    pub async fn register_device(
        &mut self,
        device_id: String,
        install_proof: String,
        display_name: Option<String>,
    ) -> Result<(), String> {
        self.request_empty(Method::POST, "v1/devices/register", Some(json!({"device_id": device_id, "install_proof": install_proof, "display_name": display_name, "platform": std::env::consts::OS})), false).await?;
        self.record_device_proof(device_id, install_proof);
        Ok(())
    }
    pub async fn presence(
        &mut self,
        device_id: String,
        install_proof: String,
        online: bool,
    ) -> Result<(), String> {
        // Send the resolved device name on presence updates so previously misnamed
        // devices (such as early Android `localhost` registrations) can auto-heal.
        let hostname = crate::device_information::hostname();
        let display_name = hostname.trim();
        let body = if !display_name.is_empty()
            && !matches!(
                display_name.to_ascii_lowercase().as_str(),
                "localhost" | "localhost.localdomain" | "localhost6" | "localhost6.localdomain6"
            ) {
            json!({"online": online, "display_name": display_name, "platform": std::env::consts::OS})
        } else {
            json!({"online": online, "platform": std::env::consts::OS})
        };
        self.request_with_token(
            Method::POST,
            &format!("v1/devices/{}/presence", path_id(&device_id)?),
            Some(body),
            &install_proof,
        )
        .await?;
        self.record_device_proof(device_id, install_proof);
        Ok(())
    }
    pub(crate) fn device_wss_credentials(
        &self,
        device_id: &str,
    ) -> Result<DeviceWssCredentials, String> {
        let proof = self.device_install_proofs.get(device_id).cloned().ok_or_else(|| "Register device or refresh its presence in this app session before starting the direct-offer agent".to_owned())?;
        let base = self
            .base_url
            .as_ref()
            .ok_or_else(|| "Configure a control-plane URL first".to_owned())?;
        let mut url = base
            .join("v1/rendezvous/ws")
            .map_err(|_| "Invalid control-plane endpoint".to_owned())?;
        match base.scheme() {
            "https" => url.set_scheme("wss"),
            "http"
                if base.host_str().is_some_and(|host| {
                    host == "127.0.0.1" || host == "localhost" || host == "::1"
                }) =>
            {
                url.set_scheme("ws")
            }
            _ => {
                return Err(
                    "Direct-offer WSS requires HTTPS (or loopback HTTP for development)".into(),
                )
            }
        }
        .map_err(|_| "Invalid control-plane WebSocket URL".to_owned())?;
        Ok(DeviceWssCredentials {
            account_epoch: self.account_epoch.clone(),
            identity: self.credential_scope().ok().map(|(service, owner)| {
                crate::domain::ResidentSshPolicy {
                    service,
                    owner,
                    device: device_id.into(),
                }
            }),
            url: url.to_string(),
            device_id: device_id.to_owned(),
            install_proof: proof,
        })
    }
    /// Withdraws the current endpoint advertisement using the ephemeral
    /// installation proof held only by this native client. The server treats
    /// the operation as idempotent and revokes live direct sessions.
    pub(crate) async fn unpublish_direct_endpoint(&self, device_id: &str) -> Result<(), String> {
        let proof = self.device_install_proofs.get(device_id).ok_or_else(|| "Register device or refresh its presence in this app session before unpublishing an endpoint".to_owned())?;
        self.request_with_token(
            Method::DELETE,
            &format!("v1/devices/{}/endpoint", path_id(device_id)?),
            None,
            proof,
        )
        .await
        .map(|_| ())
    }
    pub(crate) async fn assign_device_relay(
        &self,
        device_id: &str,
        route: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<Option<ManagedRelayAssignment>, String> {
        let proof = self
            .device_install_proofs
            .get(device_id)
            .ok_or("Register this device before requesting a relay assignment")?;
        let base = self
            .base_url
            .as_ref()
            .ok_or("Configure a control-plane URL first")?;
        let url = base
            .join(&format!(
                "v1/devices/{}/relay-assignment",
                path_id(device_id)?
            ))
            .map_err(|_| "Invalid relay assignment endpoint")?;
        let response = self
            .client
            .post(url)
            .bearer_auth(proof)
            .json(&json!({"relay_route":route,"expires_at":expires_at}))
            .send()
            .await
            .map_err(|_| "Unable to reach the configured control plane")?;
        // Old control planes have no registry API. Every managed failure remains fatal.
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(response_failure(response).await);
        }
        #[derive(Deserialize)]
        struct Wire {
            mode: String,
            relay_node_id: Option<String>,
            relay_candidate: Option<String>,
            relay_websocket_url: Option<String>,
            relay_registration: Option<String>,
            expires_at: Option<DateTime<Utc>>,
        }
        let wire: Wire = response
            .json()
            .await
            .map_err(|_| "Invalid relay assignment response")?;
        if wire.mode == "legacy" {
            if wire.relay_node_id.is_some()
                || wire.relay_candidate.is_some()
                || wire.relay_websocket_url.is_some()
                || wire.relay_registration.is_some()
            {
                return Err("Ambiguous relay assignment response".into());
            }
            return Ok(None);
        }
        if wire.mode != "managed" {
            return Err("Invalid relay assignment mode".into());
        }
        let node_id = wire
            .relay_node_id
            .filter(|value| valid_direct_session_id(value))
            .ok_or("Invalid relay node identity")?;
        let registration = wire
            .relay_registration
            .ok_or("Missing relay assignment capability")?;
        crate::opaque_relay::validate_registration(&registration)
            .map_err(|_| "Invalid relay assignment capability")?;
        let _assigned_expiry = wire
            .expires_at
            .filter(|value| *value > Utc::now() && *value <= expires_at)
            .ok_or("Invalid relay assignment expiry")?;
        Ok(Some(ManagedRelayAssignment {
            node_id,
            address: validate_relay_candidate(
                &wire.relay_candidate.ok_or("Missing relay address")?,
            )?,
            websocket_url: validated_relay_websocket_url(wire.relay_websocket_url)?,
            registration,
            route: route.to_owned(),
            #[cfg(test)]
            expires_at: _assigned_expiry,
        }))
    }

    pub(crate) async fn publish_direct_endpoint(
        &self,
        publication: DirectEndpointPublication<'_>,
    ) -> Result<Option<String>, String> {
        #[derive(Deserialize)]
        struct Wire {
            relay_registration: Option<String>,
        }
        let proof = self.device_install_proofs.get(publication.device_id).ok_or_else(|| "Register device or refresh its presence in this app session before publishing an endpoint".to_owned())?;
        let response = self.request_with_token(
            Method::POST,
            &format!("v1/devices/{}/endpoint", path_id(publication.device_id)?),
            Some(json!({"candidates":publication.candidates,"certificate_der_b64":publication.certificate_der_b64,"certificate_fingerprint":publication.certificate_fingerprint,"expires_at":publication.expires_at,"relay_node_id":publication.relay_node_id,"relay_candidate":publication.relay.map(|(candidate, _)| candidate),"relay_route":publication.relay.map(|(_, route)| route),"turn_candidate":publication.turn_candidate,"allow_public_candidates":publication.allow_public_candidates})),
            proof,
        ).await?;
        let wire: Wire = response.json().await.map_err(|_| {
            "Control plane returned an invalid endpoint publication response".to_owned()
        })?;
        match (publication.relay.is_some(), wire.relay_registration) {
            (false, None) => Ok(None),
            (true, Some(registration)) => {
                crate::opaque_relay::validate_registration(&registration)
                    .map_err(|_| "Control plane returned invalid relay registration".to_owned())?;
                Ok(Some(registration))
            }
            _ => Err("Control plane returned incomplete relay registration metadata".into()),
        }
    }
    pub async fn claim(
        &self,
        device_id: String,
        local_confirmation: bool,
        install_proof: Option<String>,
    ) -> Result<(), String> {
        self.request_empty(
            Method::POST,
            &format!("v1/devices/{}/claim", path_id(&device_id)?),
            Some(json!({"local_confirmation": local_confirmation, "install_proof": install_proof})),
            true,
        )
        .await
    }
    pub async fn grants(&self, device_id: String) -> Result<Vec<RemoteGrant>, String> {
        self.request(
            Method::GET,
            &format!("v1/devices/{}/grants", path_id(&device_id)?),
            None,
            true,
        )
        .await
    }
    pub async fn create_grant(
        &self,
        device_id: String,
        grant: GrantCreateRequest,
    ) -> Result<RemoteGrant, String> {
        self.request(
            Method::POST,
            &format!("v1/devices/{}/grants", path_id(&device_id)?),
            Some(serde_json::to_value(grant).map_err(|_| "invalid grant request")?),
            true,
        )
        .await
    }
    pub async fn revoke_grant(&self, grant_id: String) -> Result<(), String> {
        self.request_empty(
            Method::POST,
            &format!("v1/grants/{}/revoke", path_id(&grant_id)?),
            None,
            true,
        )
        .await
    }
    pub async fn create_temporary_access(
        &self,
        device_id: String,
        request: TemporaryAccessCreateRequest,
    ) -> Result<TemporaryAccessCreated, String> {
        self.request_for_installation(
            &format!("v1/devices/{}/temporary-access", path_id(&device_id)?),
            serde_json::to_value(request).map_err(|_| "invalid temporary-access request")?,
        )
        .await
    }
    pub(crate) async fn create_device_invitation(
        &self,
        device_id: &str,
        manual_confirmation: bool,
    ) -> Result<TemporaryAccessCreated, String> {
        let invitation: InvitationWire = self
            .request(
                Method::POST,
                "v1/device-invitations",
                Some(json!({"device_id": device_id})),
                true,
            )
            .await?;
        finish_device_invitation(invitation, manual_confirmation)
    }
    pub async fn temporary_access(
        shared: &tokio::sync::Mutex<Self>,
        device_id: String,
    ) -> Result<Vec<RemoteTemporaryAccess>, String> {
        // A background read can spend almost 30 seconds retrying. Keep the
        // receiver's credentials and endpoint renewal available throughout.
        let reader = shared.lock().await.primary_request_client();
        let result = reader
            .request(
                Method::GET,
                &format!("v1/devices/{}/temporary-access", path_id(&device_id)?),
                None,
                true,
            )
            .await;
        if !reader.account_epoch_live() {
            return Err("Control plane account changed".into());
        }
        result
    }
    pub async fn revoke_temporary_access(
        &self,
        device_id: String,
        access_id: String,
    ) -> Result<(), String> {
        self.request_empty(
            Method::POST,
            &format!(
                "v1/devices/{}/temporary-access/{}/revoke",
                path_id(&device_id)?,
                path_id(&access_id)?
            ),
            None,
            true,
        )
        .await
    }
    pub async fn verify_temporary_access(
        &self,
        device_id: String,
        credential: String,
        capability: String,
    ) -> Result<TemporaryAccessVerification, String> {
        self.request(
            Method::POST,
            "v1/temporary-access/verify",
            Some(json!({
                "device_id": device_id,
                "credential": credential,
                "capability": capability,
            })),
            false,
        )
        .await
    }
    pub async fn grants_shared_with_me(&self) -> Result<Vec<RemoteGrant>, String> {
        self.request(Method::GET, "v1/grants/shared-with-me", None, true)
            .await
    }
    pub async fn grants_shared_by_me(&self) -> Result<Vec<RemoteGrant>, String> {
        self.request(Method::GET, "v1/grants/shared-by-me", None, true)
            .await
    }
    pub async fn bind_device_session(&self, id: &str) -> Result<(), String> {
        let local = LocalInstallation {
            device_id: id.to_owned(),
            proof: self.installation_proof(id)?,
        };
        self.send_with_installation(
            Method::POST,
            &format!("v1/devices/{}/session", path_id(id)?),
            None,
            true,
            Some(&local),
        ).await.map(|_| ())
    }

    pub async fn delete_device(&self, id: &str) -> Result<(), String> {
        self.request_empty(Method::DELETE, &format!("v1/devices/{}", path_id(id)?), None, true).await?;
        self.invalidate_owned_device_cache();
        Ok(())
    }

    pub async fn owned_devices(&self) -> Result<Vec<RemoteDevice>, String> {
        let devices = self.fetch_owned_devices().await?;
        self.cache_owned_devices(&devices);
        Ok(devices)
    }

    pub(crate) async fn fetch_owned_devices(&self) -> Result<Vec<RemoteDevice>, String> {
        self.request(Method::GET, "v1/devices/mine", None, true)
            .await
    }

    pub(crate) fn cache_owned_devices(&self, devices: &[RemoteDevice]) {
        // 每次成功拉取本人设备列表时同步更新 60s 短缓存，供点击功能直接判定是否同账号设备。
        if let Some(account_id) = self.account_id.as_ref() {
            let device_ids = devices.iter().map(|d| d.id.clone()).collect();
            if let Ok(mut cache) = self.owned_device_cache.lock() {
                *cache = Some(OwnedDeviceCache {
                    account_id: account_id.clone(),
                    fetched_at: std::time::Instant::now(),
                    device_ids,
                });
            }
        }
    }

    /// 主动失效同账号设备列表缓存，当服务端拒绝同账号访问或设备所有权发生转移时立即清空。
    pub fn invalidate_owned_device_cache(&self) {
        if let Ok(mut cache) = self.owned_device_cache.lock() {
            *cache = None;
        }
    }

    /// 判断目标设备是否归属于当前已登录账号；优先命中 60 秒账号级缓存，过期或未命中时实时拉取校验。
    pub async fn is_owned_device(&self, device_id: &str) -> bool {
        let Some(account_id) = self.account_id.as_deref() else {
            return false;
        };
        if self.access_token.is_none()
            || !self.expires_at.is_some_and(|expires| expires > Utc::now())
        {
            return false;
        }
        let mut stale_fallback = false;
        if let Ok(cache) = self.owned_device_cache.lock() {
            if let Some(entry) = cache.as_ref() {
                if entry.account_id == account_id {
                    if entry.fetched_at.elapsed() < OWNED_DEVICE_CACHE_TTL {
                        return entry.device_ids.contains(device_id);
                    }
                    stale_fallback = entry.device_ids.contains(device_id);
                }
            }
        }
        match self.owned_devices().await {
            Ok(devices) => devices.iter().any(|device| device.id == device_id),
            Err(_) => stale_fallback,
        }
    }
    pub(crate) async fn virtual_lan_runtime_config(
        &self,
        network_id: &str,
        device_id: &str,
    ) -> Result<crate::virtual_lan::VirtualLanConfig, String> {
        let network = self
            .virtual_lans()
            .await?
            .into_iter()
            .find(|network| network.id == network_id && network.membership_status == "accepted")
            .ok_or_else(|| {
                "Accept the virtual LAN invitation before starting the interface".to_owned()
            })?;
        let peer = self
            .virtual_lan_peers(network_id)
            .await?
            .into_iter()
            .find(|peer| peer.device_id == device_id)
            .ok_or_else(|| {
                "Join this device to the virtual LAN before starting the interface".to_owned()
            })?;
        if self.account_id.as_deref() != Some(peer.account_id.as_str()) {
            return Err("This virtual LAN device belongs to another account".into());
        }
        let base = self
            .base_url
            .as_ref()
            .ok_or("Configure a control plane first")?;
        let legacy = match std::env::var("AIXNN_VIRTUAL_LAN_PROVIDER").as_deref() {
            Ok("legacy_wss") => true,
            Ok("cloudflare_turn") | Err(_) => false,
            Ok(_) => return Err("Unsupported virtual LAN provider".into()),
        };
        let mut url = base
            .join(&format!(
                "v1/virtual-lans/{}/{}",
                path_id(network_id)?,
                if legacy { "tunnel" } else { "control" }
            ))
            .map_err(|_| "Invalid virtual LAN tunnel URL")?;
        let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
        url.set_scheme(scheme)
            .map_err(|_| "Invalid virtual LAN tunnel scheme")?;
        let install_proof = crate::installation_identity::existing_proof(device_id)
            .map_err(|error| error.to_string())?;
        let turn_credentials = if legacy {
            None
        } else {
            let response: Value = self.request(Method::POST,
                &format!("v1/virtual-lans/{}/turn-credentials", path_id(network_id)?),
                Some(serde_json::json!({"device_id": device_id, "install_proof": &install_proof, "access_token": self.access_token.as_ref().ok_or("Sign in before starting the virtual LAN")?})), true).await?;
            Some(crate::virtual_lan::parse_turn_credentials(response).await?)
        };
        Ok(crate::virtual_lan::VirtualLanConfig {
            network_id: network.id,
            cidr: network
                .cidr
                .parse()
                .map_err(|_| "Control plane returned invalid virtual LAN subnet")?,
            virtual_ip: peer
                .virtual_ip
                .parse()
                .map_err(|_| "Control plane returned invalid virtual IP")?,
            tunnel_url: url.to_string(),
            provider: match turn_credentials {
                Some(credentials) => {
                    crate::virtual_lan::TransportProvider::CloudflareTurn(credentials)
                }
                None => crate::virtual_lan::TransportProvider::LegacyWss,
            },
            session_id: String::new(),
            access_token: self
                .access_token
                .clone()
                .ok_or("Sign in before starting the virtual LAN")?,
            device_id: device_id.to_owned(),
            install_proof,
        })
    }

    pub async fn orca_relay_link(
        &self,
        target: Option<&str>,
        label: Option<&str>,
    ) -> Result<Value, String> {
        let mut body = serde_json::Map::new();
        if let Some(target) = target.map(str::trim).filter(|s| !s.is_empty()) {
            body.insert("target".into(), Value::String(target.to_owned()));
        }
        if let Some(label) = label.map(str::trim).filter(|s| !s.is_empty()) {
            body.insert("label".into(), Value::String(label.to_owned()));
        }
        let payload = if body.is_empty() {
            None
        } else {
            Some(Value::Object(body))
        };
        self.request(Method::POST, "v1/orca/link", payload, true)
            .await
    }

    pub async fn orca_relay_links(&self) -> Result<Value, String> {
        self.request(Method::GET, "v1/orca/links", None, true).await
    }

    pub async fn orca_relay_revoke(&self, id: &str) -> Result<Value, String> {
        let id = path_id(id)?;
        self.request(
            Method::POST,
            &format!("v1/orca/links/{id}/revoke"),
            None,
            true,
        )
        .await
    }

    pub async fn personal_relay(
        &self,
        action: &str,
        id: Option<&str>,
        input: Option<Value>,
    ) -> Result<Value, String> {
        let path = "v1/personal-relay";
        match action {
            "status" => self.request(Method::GET, path, None, true).await,
            "create" => {
                let body = input.or_else(|| Some(json!({})));
                self.request(Method::POST, path, body, true).await
            }
            "update" => {
                let id = path_id(id.ok_or("Missing relay ID")?)?;
                let body = Some(json!({ "update": input.unwrap_or_else(|| json!({})) }));
                self.request(Method::POST, &format!("{path}/{id}"), body, true)
                    .await
            }
            "enable" | "disable" | "remove" | "reissue" | "change_port" => {
                let id = path_id(id.ok_or("Missing relay ID")?)?;
                let body = if action == "change_port" { input } else { Some(json!(action)) };
                self.request(Method::POST, &format!("{path}/{id}"), body, true).await
            }
            _ => Err("Invalid personal relay action".into()),
        }
    }

    pub async fn virtual_lans(&self) -> Result<Vec<VirtualLan>, String> {
        self.request(Method::GET, "v1/virtual-lans", None, true)
            .await
    }
    pub async fn create_virtual_lan(
        &self,
        name: String,
        duration_hours: u16,
    ) -> Result<VirtualLan, String> {
        let body = match duration_hours {
            0 => json!({"name": name, "permanent": true}),
            1..=720 => {
                let expires_at = Utc::now() + Duration::hours(i64::from(duration_hours));
                json!({"name": name, "duration_hours": duration_hours, "expires_at": expires_at})
            }
            _ => return Err("Invalid LAN duration".into()),
        };
        self.request(Method::POST, "v1/virtual-lans", Some(body), true).await
    }
    pub async fn invite_virtual_lan(
        &self,
        network_id: &str,
        account_id: String,
    ) -> Result<(), String> {
        self.request_empty(
            Method::POST,
            &format!("v1/virtual-lans/{}/invitations", path_id(network_id)?),
            Some(json!({"account_id": account_id})),
            true,
        )
        .await
    }
    pub async fn accept_virtual_lan(&self, network_id: &str) -> Result<(), String> {
        self.request_empty(
            Method::POST,
            &format!("v1/virtual-lans/{}/accept", path_id(network_id)?),
            None,
            true,
        )
        .await
    }
    pub async fn join_virtual_lan(
        &self,
        network_id: &str,
        device_id: &str,
    ) -> Result<VirtualLanPeer, String> {
        self.request(
            Method::POST,
            &format!("v1/virtual-lans/{}/devices", path_id(network_id)?),
            Some(json!({"device_id": device_id})),
            true,
        )
        .await
    }
    pub async fn virtual_lan_peers(&self, network_id: &str) -> Result<Vec<VirtualLanPeer>, String> {
        self.request(
            Method::GET,
            &format!("v1/virtual-lans/{}/peers", path_id(network_id)?),
            None,
            true,
        )
        .await
    }
    pub async fn leave_virtual_lan(&self, network_id: &str, device_id: &str) -> Result<(), String> {
        self.request_empty(
            Method::DELETE,
            &format!(
                "v1/virtual-lans/{}/devices/{}",
                path_id(network_id)?,
                path_id(device_id)?
            ),
            None,
            true,
        )
        .await
    }
    pub async fn revoke_virtual_lan_member(
        &self,
        network_id: &str,
        account_id: &str,
    ) -> Result<(), String> {
        self.request_empty(
            Method::DELETE,
            &format!(
                "v1/virtual-lans/{}/members/{}",
                path_id(network_id)?,
                path_id(account_id)?
            ),
            None,
            true,
        )
        .await
    }
    pub async fn delete_virtual_lan(&self, network_id: &str) -> Result<(), String> {
        self.request_empty(
            Method::DELETE,
            &format!("v1/virtual-lans/{}", path_id(network_id)?),
            None,
            true,
        )
        .await
    }

    pub async fn contacts(&self) -> Result<Vec<RemoteContact>, String> {
        self.request(Method::GET, "v1/contacts", None, true).await
    }
    pub async fn invitations(&self) -> Result<Vec<RemoteContactInvitation>, String> {
        self.request(Method::GET, "v1/contacts/invitations", None, true)
            .await
    }
    pub async fn invite_contact(
        &self,
        request: ContactInvitationRequest,
    ) -> Result<RemoteContactInvitation, String> {
        self.request(
            Method::POST,
            "v1/contacts/invitations",
            Some(serde_json::to_value(request).map_err(|_| "invalid contact invitation")?),
            true,
        )
        .await
    }
    pub async fn accept_contact_invitation(&self, invitation_id: String) -> Result<(), String> {
        self.request_empty(
            Method::POST,
            &format!(
                "v1/contacts/invitations/{}/accept",
                path_id(&invitation_id)?
            ),
            None,
            true,
        )
        .await
    }
    pub async fn block_contact(&self, account_id: String) -> Result<(), String> {
        self.request_empty(
            Method::POST,
            "v1/contacts/block",
            Some(json!({"account_id": account_id})),
            true,
        )
        .await
    }
    pub async fn unblock_contact(&self, account_id: String) -> Result<(), String> {
        self.request_empty(
            Method::POST,
            "v1/contacts/unblock",
            Some(json!({"account_id": account_id})),
            true,
        )
        .await
    }
    pub async fn update_contact(
        &self,
        account_id: String,
        request: ContactUpdateRequest,
    ) -> Result<RemoteContact, String> {
        self.request(
            Method::PATCH,
            &format!("v1/contacts/{}", path_id(&account_id)?),
            Some(serde_json::to_value(request).map_err(|_| "invalid contact update")?),
            true,
        )
        .await
    }
    pub async fn audit(&self, device_id: Option<&str>) -> Result<Vec<RemoteAuditEvent>, String> {
        let path = match device_id {
            Some(id) => format!("v1/audit?device_id={}", path_id(id)?),
            None => "v1/audit".to_owned(),
        };
        self.request(Method::GET, &path, None, true).await
    }
    pub async fn issue_session_grant(
        &mut self,
        request: IssueRemoteSessionGrantRequest,
    ) -> Result<RemoteSessionGrantState, String> {
        require_remote_session_capability(&request.capability)?;
        #[derive(Deserialize)]
        struct Wire {
            session_grant: String,
            expires_at: DateTime<Utc>,
        }
        let wire: Wire = self
            .request(
                Method::POST,
                "v1/session-grants",
                Some(serde_json::to_value(&request).map_err(|_| "invalid session-grant request")?),
                true,
            )
            .await?;
        // The server's token is a 256-bit bearer artifact. Keep it only in
        // this Rust process and never derive a display value from it.
        if wire.session_grant.len() != 43 || wire.expires_at <= Utc::now() {
            return Err("Control plane returned an invalid session grant".into());
        }
        let id = format!("session-{}", self.next_session_grant);
        self.next_session_grant += 1;
        self.pending_session_grants.insert(
            id.clone(),
            PendingSessionGrant {
                token: wire.session_grant,
                access_grant_id: request.grant_id,
                device_id: request.device_id,
                capability: request.capability,
                nonce: request.nonce,
                expires_at: wire.expires_at,
            },
        );
        Ok(RemoteSessionGrantState {
            id,
            expires_at: wire.expires_at,
            state: "issued",
        })
    }
    pub async fn consume_session_grant(
        &mut self,
        id: &str,
    ) -> Result<RemoteSessionGrantState, String> {
        // Reject unavailable historical capabilities before consuming the local
        // handle or making an HTTP request.
        let pending = self
            .pending_session_grants
            .get(id)
            .ok_or_else(|| "Unknown, expired, or already consumed session grant".to_owned())?;
        require_remote_session_capability(&pending.capability)?;
        // Remove before the network call: a local handle represents one
        // attempt, so the browser cannot replay the same bearer artifact.
        let pending = self
            .pending_session_grants
            .remove(id)
            .expect("pending session grant was checked above");
        if pending.expires_at <= Utc::now() {
            return Err("Session grant has expired".into());
        }
        self.request_empty(
            Method::POST,
            "v1/session-grants/consume",
            Some(json!({
                "session_grant": pending.token,
                "device_id": pending.device_id,
                "capability": pending.capability,
                "nonce": pending.nonce,
            })),
            true,
        )
        .await?;
        Ok(RemoteSessionGrantState {
            id: id.to_owned(),
            expires_at: pending.expires_at,
            state: "consumed",
        })
    }
    /// Obtains short-lived TURN credentials while consuming one exact server
    /// session artifact. The returned handle is browser-safe; the credential,
    /// username, and relay URLs stay native-only. The handle can be consumed by
    /// the native TURN QUIC connection command.
    pub async fn issue_turn_credentials(
        &mut self,
        id: &str,
    ) -> Result<TurnCredentialState, String> {
        #[derive(Deserialize)]
        struct Wire {
            urls: Vec<String>,
            username: String,
            credential: String,
            expires_at: DateTime<Utc>,
        }
        let pending = self
            .pending_session_grants
            .get(id)
            .ok_or_else(|| "Unknown, expired, or already consumed session grant".to_owned())?;
        require_remote_session_capability(&pending.capability)?;
        let pending = self
            .pending_session_grants
            .remove(id)
            .expect("pending session grant was checked above");
        if pending.expires_at <= Utc::now() {
            return Err("Session grant has expired".into());
        }
        let wire: Wire = self
            .request(
                Method::POST,
                "v1/turn/credentials",
                Some(json!({
                    "session_grant": pending.token,
                    "device_id": pending.device_id,
                    "capability": pending.capability,
                    "nonce": pending.nonce,
                })),
                true,
            )
            .await?;
        if wire.urls.is_empty()
            || wire.urls.len() > 8
            || wire.urls.iter().any(|url| {
                url.len() > 512 || !url.starts_with("turn:") || url.contains([' ', '\n', '\r'])
            })
            || wire.username.is_empty()
            || wire.username.len() > 512
            || wire.credential.is_empty()
            || wire.credential.len() > 512
            || wire.expires_at <= Utc::now()
            || wire.expires_at > pending.expires_at
        {
            return Err("Control plane returned invalid TURN credentials".into());
        }
        let turn_id = format!("turn-{}", self.next_turn_credential);
        self.next_turn_credential += 1;
        self.pending_turn_credentials.insert(
            turn_id.clone(),
            PendingTurnCredential {
                device_id: pending.device_id,
                capability: pending.capability,
                access_grant_id: pending.access_grant_id,
                urls: wire.urls,
                username: wire.username,
                credential: wire.credential,
                expires_at: wire.expires_at,
            },
        );
        Ok(TurnCredentialState {
            id: turn_id,
            expires_at: wire.expires_at,
            state: "native_turn_ready",
        })
    }

    pub(crate) async fn take_turn_credentials(
        &mut self,
        id: &str,
        device_id: &str,
        capability: &str,
        access_grant_id: &str,
        session_expires_at: DateTime<Utc>,
    ) -> Result<crate::turn::TurnCredentials, String> {
        let pending = self
            .pending_turn_credentials
            .remove(id)
            .ok_or_else(|| "Unknown, expired, or already consumed TURN credential".to_owned())?;
        if pending.device_id != device_id
            || pending.capability != capability
            || pending.access_grant_id != access_grant_id
            || pending.expires_at > session_expires_at
        {
            return Err("TURN credential is not bound to this remote session".into());
        }
        let url = pending
            .urls
            .first()
            .ok_or_else(|| "TURN credential has no server URL".to_owned())?;
        let server = resolve_turn_server(url).await?;
        let remaining = (pending.expires_at - Utc::now())
            .to_std()
            .map_err(|_| "TURN credential has expired".to_owned())?;
        Ok(crate::turn::TurnCredentials {
            server,
            username: pending.username,
            credential: pending.credential,
            expires_at: std::time::Instant::now() + remaining,
        })
    }

    pub(crate) async fn issue_device_turn_credentials(
        &self,
        device_id: &str,
    ) -> Result<crate::turn::TurnCredentials, String> {
        #[derive(Deserialize)]
        struct Wire {
            urls: Vec<String>,
            username: String,
            credential: String,
            expires_at: DateTime<Utc>,
        }
        let proof = self
            .device_install_proofs
            .get(device_id)
            .ok_or_else(|| "Register the device before starting a TURN endpoint".to_owned())?;
        let wire: Wire = self
            .request_with_token(
                Method::POST,
                &format!("v1/devices/{}/turn/credentials", path_id(device_id)?),
                None,
                proof,
            )
            .await?
            .json()
            .await
            .map_err(|_| "Control plane returned invalid endpoint TURN credentials".to_owned())?;
        let url = wire
            .urls
            .first()
            .ok_or_else(|| "Endpoint TURN credentials have no server URL".to_owned())?;
        let server = resolve_turn_server(url).await?;
        let remaining = (wire.expires_at - Utc::now())
            .to_std()
            .map_err(|_| "Endpoint TURN credentials have expired".to_owned())?;
        Ok(crate::turn::TurnCredentials {
            server,
            username: wire.username,
            credential: wire.credential,
            expires_at: std::time::Instant::now() + remaining,
        })
    }

    /// Checks the current direct endpoint liveness without consuming the exact
    /// server session artifact. The response contains advisory state only;
    /// endpoint candidates, certificates, and proofs stay native-only.
    pub async fn direct_endpoint_readiness(
        &self,
        id: &str,
    ) -> Result<DirectEndpointReadinessState, String> {
        #[derive(Deserialize)]
        struct Wire {
            state: String,
        }
        let pending = self
            .pending_session_grants
            .get(id)
            .ok_or_else(|| "Unknown, expired, or already consumed session grant".to_owned())?;
        require_remote_session_capability(&pending.capability)?;
        if pending.expires_at <= Utc::now() {
            return Err("Session grant has expired".into());
        }
        let wire: Wire = self
            .request(
                Method::POST,
                &format!(
                    "v1/devices/{}/endpoint/readiness",
                    path_id(&pending.device_id)?
                ),
                Some(json!({
                    "session_grant": pending.token,
                    "capability": pending.capability,
                    "nonce": pending.nonce,
                })),
                true,
            )
            .await?;
        let state = match wire.state.as_str() {
            "ready" => "ready",
            // The endpoint is live, but the target requires an explicit local
            // confirmation before the pending offer can be activated. Keep
            // this advisory state distinct so the caller can present the
            // confirmation flow instead of treating a healthy device as
            // unavailable.
            "confirmation_required" => "confirmation_required",
            "stale" => "stale",
            "unavailable" => "unavailable",
            _ => return Err("Control plane returned an invalid endpoint readiness state".into()),
        };
        Ok(DirectEndpointReadinessState { state })
    }

    /// Fetches a device-authenticated, short-lived direct endpoint while
    /// consuming the exact server session artifact.  Certificate/candidate
    /// data stays in Rust and is never serialized to the browser.
    pub(crate) async fn discover_direct_endpoint(
        &mut self,
        id: &str,
    ) -> Result<DirectEndpointMaterial, String> {
        let pending = self
            .pending_session_grants
            .get(id)
            .ok_or_else(|| "Unknown, expired, or already consumed session grant".to_owned())?;
        require_remote_session_capability(&pending.capability)?;
        let pending = self
            .pending_session_grants
            .remove(id)
            .expect("pending session grant was checked above");
        let wire: EndpointWire = self.request(Method::POST, &format!("v1/devices/{}/endpoint/discover", path_id(&pending.device_id)?), Some(json!({"session_grant":pending.token,"capability":pending.capability,"nonce":pending.nonce})), true).await?;
        let candidates = legacy_compatible_endpoint_candidates(wire.candidates, wire.candidate);
        let addresses = candidates
            .iter()
            .map(|candidate| {
                validate_discovered_endpoint(
                    candidate,
                    &wire.certificate_der_b64,
                    &wire.certificate_fingerprint,
                    wire.expires_at,
                )
                .map(|(address, _)| address)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if addresses.is_empty() {
            return Err("Control plane returned no direct candidates".into());
        }
        let (_, certificate_der) = validate_discovered_endpoint(
            &candidates[0],
            &wire.certificate_der_b64,
            &wire.certificate_fingerprint,
            wire.expires_at,
        )?;
        if !valid_direct_session_id(&wire.direct_session_id) {
            return Err("Control plane returned invalid direct session identity".into());
        }
        if wire.authorization_id != pending.access_grant_id {
            return Err("Control plane returned an authorization identity mismatch".into());
        }
        if wire.relay_candidate.is_none() && wire.relay_websocket_url.is_some() {
            return Err("Control plane returned incomplete relay metadata".into());
        }
        let relay = match (
            wire.relay_candidate,
            wire.relay_route,
            wire.relay_registration,
        ) {
            (None, None, None) => None,
            (Some(candidate), Some(route), Some(registration)) => {
                crate::opaque_relay::validate_registration(&registration)
                    .map_err(|_| "Control plane returned invalid relay registration".to_owned())?;
                Some(RelayEndpointMaterial {
                    address: validate_relay_candidate(&candidate)?,
                    route: validate_relay_route(&route)?,
                    registration,
                    websocket_url: validated_relay_websocket_url(wire.relay_websocket_url)?,
                })
            }
            _ => return Err("Control plane returned incomplete relay metadata".into()),
        };
        let turn_candidate = wire
            .turn_candidate
            .map(|candidate| validate_turn_candidate(&candidate))
            .transpose()?;
        let direct_session_id = wire.direct_session_id;
        Ok(DirectEndpointMaterial {
            credential_scope: None,
            credential_kind: None,
            direct_session_id,
            device_id: pending.device_id,
            addresses,
            relay,
            active_relay_registration: None,
            turn_candidate,
            certificate_der,
            access_grant_id: pending.access_grant_id,
            nonce: pending.nonce,
            capability: pending.capability,
            expires_at: wire.expires_at,
        })
    }

    fn credential_scope(&self) -> Result<(String, String), String> {
        let config = self.config();
        if !config.authenticated {
            return Err("Sign in to use the device credential".into());
        }
        Ok((
            config.base_url,
            config
                .account_id
                .ok_or("Sign in to use the device credential")?,
        ))
    }
    fn require_credential_scope(&self, expected: Option<&(String, String)>) -> Result<(), String> {
        if Some(&self.credential_scope()?) != expected {
            return Err(
                "The device credential belongs to a different control plane or account".into(),
            );
        }
        Ok(())
    }
    pub(crate) fn set_local_device_id(&mut self, device_id: String) {
        // 本机设备 ID 重置变更后立即使旧的 account_epoch 失效，防止在途主设备审批轮询继续使用旧安装身份。
        if self
            .local_device_id
            .as_deref()
            .is_some_and(|previous| previous != device_id)
        {
            self.invalidate_account_epoch();
            #[cfg(target_os = "macos")]
            self.startup_installation.take();
        }
        self.local_device_id = Some(device_id);
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn reuse_startup_identity(
        &mut self,
        identity: crate::installation_identity::InstallationIdentity,
    ) {
        if self.config().authenticated && self.local_device_id.as_ref() == Some(&identity.device_id) {
            self.startup_installation = Some(LocalInstallation {
                device_id: identity.device_id,
                proof: identity.proof,
            });
        }
    }

    #[cfg(target_os = "macos")]
    fn cached_local_proof(&self, device_id: &str) -> Option<&str> {
        if self.local_device_id.as_deref() != Some(device_id) {
            return None;
        }
        self.device_install_proofs.get(device_id).map(String::as_str).or_else(|| {
            self.startup_installation.as_ref()
                .filter(|local| local.device_id == device_id)
                .map(|local| local.proof.as_str())
        })
    }

    pub(crate) fn installation_proof(&self, device_id: &str) -> Result<String, String> {
        #[cfg(target_os = "macos")]
        if let Some(proof) = self.cached_local_proof(device_id) {
            return Ok(proof.to_owned());
        }
        crate::installation_identity::existing_proof(device_id).map_err(|error| error.to_string())
    }

    fn local_installation(&self) -> Result<LocalInstallation, String> {
        let device_id = self
            .local_device_id
            .as_ref()
            .ok_or("Local device identity is unavailable")?;
        let proof = self.installation_proof(device_id)?;
        Ok(LocalInstallation {
            device_id: device_id.clone(),
            proof,
        })
    }

    // A manual invitation can require a decision on this very installation.
    // Leave the shared client available while the server waits for both dialogs.
    pub(crate) fn primary_request_client(&self) -> Self {
        Self {
            account_epoch: self.account_epoch.clone(),
            access_token: self.access_token.clone(),
            base_url: self.base_url.clone(),
            account_id: self.account_id.clone(),
            expires_at: self.expires_at,
            local_device_id: self.local_device_id.clone(),
            ..Self::with_http_client(self.client.clone())
        }
    }

    // The main window polls this endpoint every three seconds. Give only this
    // short-lived reader a copy of the local proof, never the endpoint map.
    pub(crate) fn primary_status_reader(&self) -> Self {
        let reader = self.primary_request_client();
        #[cfg(target_os = "macos")]
        let reader = Self {
            startup_installation: self.local_device_id.as_ref().and_then(|id| {
                self.cached_local_proof(id).map(|proof| LocalInstallation {
                    device_id: id.clone(),
                    proof: proof.to_owned(),
                })
            }),
            ..reader
        };
        reader
    }

    pub(crate) fn account_epoch_live(&self) -> bool {
        self.account_epoch.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) async fn primary_device_status(
        &self,
        pending_only: bool,
    ) -> Result<PrimaryDeviceStatus, String> {
        let local = self.local_installation()?;
        self.request(
            Method::POST,
            "v1/me/primary-device/status",
            Some(json!({
                "pending_only": pending_only,
                "device_id": local.device_id,
                "install_proof": local.proof,
            })),
            true,
        )
        .await
    }

    pub(crate) async fn make_device_ineligible_for_reset(
        &self,
        device_id: &str,
    ) -> Result<(), String> {
        if self.config().authenticated
            && self
                .owned_devices()
                .await?
                .iter()
                .any(|entry| entry.id == device_id && entry.status != "isolated")
        {
            // Isolation and primary selection share the service's device/account
            // locks. A status read alone cannot prevent a concurrent selection.
            self.request_empty(
                Method::POST,
                &format!("v1/devices/{}/isolate", path_id(device_id)?),
                None,
                true,
            )
            .await?;
            self.invalidate_owned_device_cache();
        }
        Ok(())
    }

    pub(crate) async fn request_primary_recovery_code(&self) -> Result<(), String> {
        let local = self.local_installation()?;
        self.request_empty(
            Method::POST,
            "v1/me/primary-device/recovery-code",
            Some(json!({"device_id":local.device_id,"install_proof":local.proof})),
            true,
        ).await
    }

    pub(crate) async fn set_primary_device(
        &self,
        target_device_id: &str,
        recovery_code: Option<&str>,
        password: Option<&str>,
        totp_code: Option<&str>,
    ) -> Result<(), String> {
        let local = self.local_installation()?;
        self.request_empty(
            Method::POST,
            "v1/me/primary-device/set",
            Some(json!({
                "device_id": local.device_id,
                "install_proof": local.proof,
                "target_device_id": target_device_id,
                "recovery_code": recovery_code,
                "password": password,
                "totp_code": totp_code,
            })),
            true,
        )
        .await
    }

    pub(crate) async fn decide_primary_device_request(
        &self,
        request_id: &str,
        decision: PrimaryDeviceDecision,
        password: Option<&str>,
        totp_code: Option<&str>,
    ) -> Result<(), String> {
        let local = self.local_installation()?;
        self.request_empty(
            Method::POST,
            &format!(
                "v1/me/primary-device/requests/{}/decision",
                path_id(request_id)?
            ),
            Some(json!({
                "device_id": local.device_id,
                "install_proof": local.proof,
                "decision": decision,
                "password": password,
                "totp_code": totp_code,
            })),
            true,
        )
        .await
    }

    // Reconnect must not create a durable request or start the primary-only wait.
    pub(crate) async fn has_device_approval(
        &self,
        target: &str,
        tool: Option<&str>,
    ) -> Result<bool, String> {
        let local = self.local_installation()?;
        let status = self
            .primary_approval_request_status(&local, target, "device.connect", tool, None)
            .await?;
        Ok(status.is_some_and(|request| request.state == "approved"))
    }

    async fn primary_approval_request_status(
        &self,
        local: &LocalInstallation,
        target_device_id: &str,
        capability: &str,
        requested_tool: Option<&str>,
        request_id: Option<&str>,
    ) -> Result<Option<PrimaryRequestStatusWire>, String> {
        match self
            .request::<PrimaryRequestStatusWire>(
                Method::POST,
                "v1/device-control/requests/status",
                Some(json!({
                    "device_id": local.device_id,
                    "install_proof": local.proof,
                    "target_device_id": target_device_id,
                    "capability": capability,
                    "requested_tool": requested_tool,
                    "request_id": request_id,
                })),
                true,
            )
            .await
        {
            Ok(wire) => Ok(Some(wire)),
            Err(error)
                if error == response_error(StatusCode::NOT_FOUND)
                    || error == response_error(StatusCode::METHOD_NOT_ALLOWED) =>
            {
                // 兼容尚未升级轻量状态查询端点的旧控制面，由调用方自动回退到 primary_device_status。
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    async fn poll_primary_approval(
        &self,
        local: &LocalInstallation,
        target_device_id: &str,
        capability: &str,
        requested_tool: Option<&str>,
        timeout: std::time::Duration,
        base_interval: std::time::Duration,
    ) -> Result<(), String> {
        let mut waiting = ApprovalWait {
            source: &local.device_id,
            target: target_device_id,
            capability,
            tool: requested_tool,
            id: None,
        };
        let started = std::time::Instant::now();
        let mut use_lightweight = true;
        let mut error_backoff = base_interval;
        let max_backoff = (base_interval * 5).max(std::time::Duration::from_millis(50));
        // The preflight creates requests and is rate limited. Read status only.
        // The server excludes expired requests and checks approval again at connect.
        tokio::time::timeout(timeout, async {
            loop {
                if !self.account_epoch_live() {
                    return Err("Account changed during connection".into());
                }
                let poll_outcome = if use_lightweight {
                    match self
                        .primary_approval_request_status(
                            local,
                            target_device_id,
                            capability,
                            requested_tool,
                            waiting.id.as_deref(),
                        )
                        .await
                    {
                        Ok(Some(wire)) => waiting.apply_status(wire.request_id, &wire.state),
                        Ok(None) => {
                            use_lightweight = false;
                            self.primary_device_status(false)
                                .await
                                .and_then(|status| waiting.approved(&status.requests))
                        }
                        Err(error) => Err(error),
                    }
                } else {
                    self.primary_device_status(false)
                        .await
                        .and_then(|status| waiting.approved(&status.requests))
                };
                match poll_outcome {
                    Ok(true) => return Ok(()),
                    Ok(false) => {
                        error_backoff = base_interval;
                        let steady = if started.elapsed() >= std::time::Duration::from_secs(30) {
                            (base_interval * 3) / 2
                        } else {
                            base_interval
                        };
                        tokio::time::sleep(steady).await;
                    }
                    Err(error) if is_transient_poll_error(&error) => {
                        tokio::time::sleep(error_backoff).await;
                        error_backoff = (error_backoff * 2).min(max_backoff);
                    }
                    Err(error) => return Err(error),
                }
            }
        })
        .await
        .map_err(|_| PRIMARY_EXPIRED.to_owned())?
    }

    pub(crate) async fn check_primary_approval(
        &self,
        target_device_id: &str,
        capability: &str,
        requested_tool: Option<&str>,
        on_pending: impl FnOnce(),
    ) -> Result<(), String> {
        let local = self.local_installation()?;
        let response = self
            .send(
                Method::POST,
                "v1/device-control/requests",
                Some(json!({
                    "device_id": local.device_id,
                    "install_proof": local.proof,
                    "target_device_id": target_device_id,
                    "capability": capability,
                    "requested_tool": requested_tool,
                })),
                true,
            )
            .await;
        match response {
            Ok(response) if response.status() == StatusCode::NO_CONTENT => Ok(()),
            Ok(_) => Err("The control plane does not support primary device approval. Update it before connecting.".into()),
            Err(error) if error == response_error(StatusCode::NOT_FOUND) || error == response_error(StatusCode::METHOD_NOT_ALLOWED) => {
                Err("The control plane does not support primary device approval. Update it before connecting.".into())
            }
            Err(error) if error == PRIMARY_PENDING => {
                on_pending();
                self.poll_primary_approval(
                    &local,
                    target_device_id,
                    capability,
                    requested_tool,
                    std::time::Duration::from_secs(600),
                    std::time::Duration::from_secs(2),
                )
                .await
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) async fn connect_temporary_access_of_kind(
        &self,
        device_id: &str,
        credential: &str,
        capability: &str,
        nonce: &str,
        credential_kind: Option<&str>,
        requested_tool: Option<&str>,
    ) -> Result<DirectEndpointMaterial, String> {
        let credential_kind = credential_kind.unwrap_or("auto");
        if credential_kind == "invitation" {
            return Err("Use a connection request to ask the target device to accept".into());
        }
        self.connect_temporary_access_with_policy(
            device_id,
            credential,
            capability,
            nonce,
            Some(credential_kind),
            requested_tool,
            false,
        )
        .await
    }

    /// Network advertisements expire independently from the authorization.
    /// Governed or manually accepted sessions may be durable; temporary code
    /// sessions carry their own bounded absolute expiry.
    fn resolve_connect_session_expiry(
        capability: &str,
        wire_session_expires_at: Option<DateTime<Utc>>,
        wire_expires_at: DateTime<Utc>,
    ) -> Result<DateTime<Utc>, String> {
        match wire_session_expires_at {
            Some(expiry)
                if capability == "device.connect"
                    && expiry >= wire_expires_at
                    && (expiry.to_rfc3339() == "9999-12-31T23:59:59+00:00"
                        || (expiry > Utc::now() && expiry <= Utc::now() + Duration::hours(24))) =>
            {
                Ok(expiry)
            }
            Some(_) => Err("Invalid network session expiry".into()),
            None => Ok(wire_expires_at),
        }
    }

    /// 发起临时/直连端点协商；当 `require_same_account` 为 true 时由控制平面在事务内强制校验当前账号是否为设备所有者，
    /// 防止非同账号设备借由本地陈旧缓存或同账号邀请路径发起连接。
    pub(crate) async fn connect_temporary_access_with_policy(
        &self,
        device_id: &str,
        credential: &str,
        capability: &str,
        nonce: &str,
        credential_kind: Option<&str>,
        requested_tool: Option<&str>,
        require_same_account: bool,
    ) -> Result<DirectEndpointMaterial, String> {
        let credential_scope = self.credential_scope()?;
        let wire: EndpointWire = match self
            .request_for_installation(
                "v1/temporary-access/connect",
                json!({
                    "credential_kind": credential_kind,
                    "requested_tool": requested_tool,
                    "require_same_account": require_same_account,
                    "supports_finite_session_expiry": true,
                    "device_id": device_id,
                    "credential": credential,
                    "capability": capability,
                    "nonce": nonce,
                }),
            )
            .await
        {
            Ok(wire) => wire,
            Err(error)
                if require_same_account && error == response_error(StatusCode::FORBIDDEN) =>
            {
                self.invalidate_owned_device_cache();
                return Err(
                    "Same-account connection is only allowed for devices owned by your account"
                        .into(),
                );
            }
            Err(error) => return Err(error),
        };
        let session_expiry = Self::resolve_connect_session_expiry(
            capability,
            wire.session_expires_at,
            wire.expires_at,
        )?;
        let candidates = legacy_compatible_endpoint_candidates(wire.candidates, wire.candidate);
        let addresses = candidates
            .iter()
            .map(|candidate| {
                validate_discovered_endpoint(
                    candidate,
                    &wire.certificate_der_b64,
                    &wire.certificate_fingerprint,
                    wire.expires_at,
                )
                .map(|(address, _)| address)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if addresses.is_empty() {
            return Err("Control plane returned no direct candidates".into());
        }
        let (_, certificate_der) = validate_discovered_endpoint(
            &candidates[0],
            &wire.certificate_der_b64,
            &wire.certificate_fingerprint,
            wire.expires_at,
        )?;
        if !valid_direct_session_id(&wire.direct_session_id) {
            return Err("Control plane returned invalid direct session identity".into());
        }
        if wire.relay_candidate.is_none() && wire.relay_websocket_url.is_some() {
            return Err("Control plane returned incomplete relay metadata".into());
        }
        let relay = match (
            wire.relay_candidate,
            wire.relay_route,
            wire.relay_registration,
        ) {
            (None, None, None) => None,
            (Some(candidate), Some(route), Some(registration)) => {
                crate::opaque_relay::validate_registration(&registration)
                    .map_err(|_| "Control plane returned invalid relay registration".to_owned())?;
                Some(RelayEndpointMaterial {
                    address: validate_relay_candidate(&candidate)?,
                    route: validate_relay_route(&route)?,
                    registration,
                    websocket_url: validated_relay_websocket_url(wire.relay_websocket_url)?,
                })
            }
            _ => return Err("Control plane returned incomplete relay metadata".into()),
        };
        let turn_candidate = wire
            .turn_candidate
            .map(|candidate| validate_turn_candidate(&candidate))
            .transpose()?;
        if !valid_direct_session_id(&wire.authorization_id) {
            return Err("Control plane returned invalid temporary authorization identity".into());
        }
        Ok(DirectEndpointMaterial {
            credential_scope: Some(credential_scope),
            credential_kind: wire.credential_kind,
            direct_session_id: wire.direct_session_id,
            device_id: device_id.to_owned(),
            addresses,
            relay,
            active_relay_registration: None,
            turn_candidate,
            certificate_der,
            // The temporary access UUID is the exact target-side binding
            // identity.  It is returned by the server as the offer's grant
            // field and is not a durable grant.
            access_grant_id: wire.authorization_id,
            nonce: nonce.to_owned(),
            capability: capability.to_owned(),
            expires_at: session_expiry,
        })
    }

    /// Obtains native-only TURN credentials bound to the exact temporary
    /// direct session.  This does not consume another temporary-access use.
    pub(crate) async fn issue_temporary_turn_credentials(
        &self,
        material: &DirectEndpointMaterial,
        credential: &str,
    ) -> Result<crate::turn::TurnCredentials, String> {
        self.require_credential_scope(material.credential_scope.as_ref())?;
        #[derive(Deserialize)]
        struct Wire {
            urls: Vec<String>,
            username: String,
            credential: String,
            expires_at: DateTime<Utc>,
        }
        let wire: Wire = self
            .request_for_installation(
                "v1/temporary-access/turn/credentials",
                json!({
                    "device_id": material.device_id,
                    "direct_session_id": material.direct_session_id,
                    "credential": credential,
                    "capability": material.capability,
                    "nonce": material.nonce,
                }),
            )
            .await?;
        if wire.urls.is_empty()
            || wire.urls.len() > 8
            || wire.urls.iter().any(|url| {
                url.len() > 512 || !url.starts_with("turn:") || url.contains([' ', '\n', '\r'])
            })
            || wire.username.is_empty()
            || wire.username.len() > 512
            || wire.credential.is_empty()
            || wire.credential.len() > 512
            || wire.expires_at <= Utc::now()
            || wire.expires_at > material.expires_at
        {
            return Err("Control plane returned invalid temporary TURN credentials".into());
        }
        let server = resolve_turn_server(
            wire.urls
                .first()
                .ok_or_else(|| "Temporary TURN credentials have no server URL".to_owned())?,
        )
        .await?;
        let remaining = (wire.expires_at - Utc::now())
            .to_std()
            .map_err(|_| "Temporary TURN credentials have expired".to_owned())?;
        Ok(crate::turn::TurnCredentials {
            server,
            username: wire.username,
            credential: wire.credential,
            expires_at: std::time::Instant::now() + remaining,
        })
    }

    /// Closes a temporary direct session after native connection failure or
    /// an explicit local stop. The server treats this operation as idempotent
    /// for the exact session tuple.
    pub(crate) async fn disconnect_temporary_access(
        &self,
        material: &DirectEndpointMaterial,
        credential: &str,
    ) -> Result<(), String> {
        self.require_credential_scope(material.credential_scope.as_ref())?;
        self.request_empty(
            Method::POST,
            "v1/temporary-access/disconnect",
            Some(json!({
                "device_id": material.device_id,
                "direct_session_id": material.direct_session_id,
                "credential": credential,
                "capability": material.capability,
                "nonce": material.nonce,
            })),
            false,
        )
        .await
    }

    /// Re-reads candidates and certificate material for an already-live
    /// durable direct session without consuming another grant or session
    /// artifact. The returned material keeps the original session tuple.
    pub(crate) async fn refresh_direct_endpoint(
        &self,
        material: &DirectEndpointMaterial,
    ) -> Result<DirectEndpointMaterial, String> {
        self.refresh_direct_endpoint_with_route(material, None)
            .await
    }

    /// 刷新已建立持久直连会话的端点信息；当传入 `active_relay_route` 时，同时向控制平面请求
    /// 针对当前正在使用（可能处于 draining）中继路由的新 Initiator 续期令牌。
    pub(crate) async fn refresh_direct_endpoint_with_route(
        &self,
        material: &DirectEndpointMaterial,
        active_relay_route: Option<&str>,
    ) -> Result<DirectEndpointMaterial, String> {
        let mut body = json!({
            "capability": material.capability,
            "nonce": material.nonce,
        });
        if let Some(route) = active_relay_route {
            body["active_relay_route"] = json!(route);
        }
        let wire: EndpointWire = self
            .request(
                Method::POST,
                &format!(
                    "v1/direct-sessions/{}/endpoint/refresh",
                    path_id(&material.direct_session_id)?
                ),
                Some(body),
                true,
            )
            .await?;
        endpoint_material_from_wire(
            wire,
            material.device_id.clone(),
            material.access_grant_id.clone(),
            material.nonce.clone(),
            material.capability.clone(),
            Some(&material.access_grant_id),
        )
    }

    /// Re-reads candidates and certificate material for an already-live
    /// temporary direct session. The credential authenticates the exact
    /// existing session but does not consume another temporary use.
    pub(crate) async fn refresh_temporary_endpoint(
        &self,
        material: &DirectEndpointMaterial,
        credential: &str,
    ) -> Result<DirectEndpointMaterial, String> {
        self.refresh_temporary_endpoint_with_route(material, credential, None)
            .await
    }

    /// 刷新临时/同账号直连会话的端点信息；当传入 `active_relay_route` 时，请求控制平面为
    /// 当前正在承载流量的中继路由签发新的 Initiator 令牌以实现不断线原地续期。
    pub(crate) async fn refresh_temporary_endpoint_with_route(
        &self,
        material: &DirectEndpointMaterial,
        credential: &str,
        active_relay_route: Option<&str>,
    ) -> Result<DirectEndpointMaterial, String> {
        self.require_credential_scope(material.credential_scope.as_ref())?;
        let mut body = json!({
            "device_id": material.device_id,
            "direct_session_id": material.direct_session_id,
            "credential": credential,
            "capability": material.capability,
            "nonce": material.nonce,
            "supports_finite_session_expiry": true,
        });
        if let Some(route) = active_relay_route {
            body["active_relay_route"] = json!(route);
        }
        let wire: EndpointWire = self
            .request_for_installation("v1/temporary-access/endpoint/refresh", body)
            .await?;
        let mut refreshed = endpoint_material_from_wire(
            wire,
            material.device_id.clone(),
            material.access_grant_id.clone(),
            material.nonce.clone(),
            material.capability.clone(),
            None,
        )?;
        refreshed.credential_scope = material.credential_scope.clone();
        refreshed.credential_kind = material.credential_kind.clone();
        Ok(refreshed)
    }

    /// Creates a scoped MagicDNS SSH access token (`mdns-<token>.aixnn.com`) for an owned device.
    pub(crate) async fn create_device_ssh_token(
        &self,
        device_id: &str,
        request: CreateDeviceSshTokenRequest,
    ) -> Result<DeviceSshTokenCreated, String> {
        let body = serde_json::to_value(request)
            .map_err(|_| "Invalid SSH access token request".to_owned())?;
        self.request(
            Method::POST,
            &format!("v1/devices/{}/ssh-tokens", path_id(device_id)?),
            Some(body),
            true,
        )
        .await
    }

    /// Lists non-secret MagicDNS SSH token metadata for an owned device.
    pub(crate) async fn list_device_ssh_tokens(
        &self,
        device_id: &str,
    ) -> Result<Vec<DeviceSshTokenSummary>, String> {
        self.request(
            Method::GET,
            &format!("v1/devices/{}/ssh-tokens", path_id(device_id)?),
            None,
            true,
        )
        .await
    }

    /// Lists non-secret MagicDNS SSH tokens across every device owned by the signed-in account.
    pub(crate) async fn list_account_ssh_tokens(
        &self,
    ) -> Result<Vec<AccountDeviceSshTokenSummary>, String> {
        self.request(Method::GET, "v1/ssh-tokens", None, true).await
    }

    pub(crate) async fn update_ssh_token_label(
        &self,
        device_id: &str,
        token_id: &str,
        label: &str,
    ) -> Result<(), String> {
        self.request_empty(
            Method::PATCH,
            &format!(
                "v1/devices/{}/ssh-tokens/{}",
                path_id(device_id)?,
                path_id(token_id)?
            ),
            Some(json!({ "label": label })),
            true,
        )
        .await
    }

    /// Revokes an SSH access token and immediately notifies backend to close CTUN + WebSSH sessions.
    pub(crate) async fn revoke_device_ssh_token(
        &self,
        device_id: &str,
        token_id: &str,
    ) -> Result<(), String> {
        self.request_empty(
            Method::POST,
            &format!(
                "v1/devices/{}/ssh-tokens/{}/revoke",
                path_id(device_id)?,
                path_id(token_id)?
            ),
            Some(json!({})),
            true,
        )
        .await
    }

    /// Resolves a MagicDNS SSH token (`mdns-<token>.aixnn.com`) into pinned CTUN endpoint
    /// material without requiring device ownership or a logged-in account on the initiator.
    pub(crate) async fn connect_mdns_ssh_token(
        &self,
        token: &str,
        nonce: &str,
    ) -> Result<DirectEndpointMaterial, String> {
        let wire: MdnsSshConnectWire = self
            .request(
                Method::POST,
                "v1/mdns-ssh/connect",
                Some(json!({
                    "token": token,
                    "nonce": nonce,
                })),
                false,
            )
            .await?;
        let auth_id = wire.endpoint.authorization_id.clone();
        let mut material = endpoint_material_from_wire(
            wire.endpoint,
            wire.device_id,
            auth_id,
            nonce.to_owned(),
            "ssh.terminal".to_owned(),
            None,
        )?;
        material.credential_kind = Some("mdns_ssh_token".to_owned());
        material.credential_scope = None;
        Ok(material)
    }

    /// Best-effort close notification for a native `mdns-<token>` CTUN session.
    pub(crate) async fn disconnect_mdns_ssh_token(
        &self,
        material: &DirectEndpointMaterial,
        token: &str,
    ) -> Result<(), String> {
        self.request_empty(
            Method::POST,
            "v1/mdns-ssh/disconnect",
            Some(json!({
                "token": token,
                "device_id": material.device_id,
                "direct_session_id": material.direct_session_id,
                "nonce": material.nonce,
            })),
            false,
        )
        .await
    }

    /// Revokes the server-side durable direct session without revoking its
    /// underlying grant. The account bearer remains native-only.
    pub(crate) async fn revoke_direct_session(
        &self,
        direct_session_id: &str,
    ) -> Result<(), String> {
        self.request_empty(
            Method::POST,
            &format!("v1/direct-sessions/{}/revoke", path_id(direct_session_id)?),
            None,
            true,
        )
        .await
    }

    async fn request_for_installation<T: DeserializeOwned>(
        &self,
        path: &str,
        body: Value,
    ) -> Result<T, String> {
        let local = self.local_installation()?;
        self.send_with_installation(Method::POST, path, Some(body), true, Some(&local))
            .await?
            .json()
            .await
            .map_err(|_| "Control plane returned an invalid response".to_owned())
    }

    async fn request<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        authenticated: bool,
    ) -> Result<T, String> {
        let response = self.send(method, path, body, authenticated).await?;
        response
            .json()
            .await
            .map_err(|_| "Control plane returned an invalid response".to_owned())
    }
    async fn request_empty(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        authenticated: bool,
    ) -> Result<(), String> {
        self.send(method, path, body, authenticated)
            .await
            .map(|_| ())
    }
    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        authenticated: bool,
    ) -> Result<reqwest::Response, String> {
        self.send_with_installation(method, path, body, authenticated, None)
            .await
    }

    async fn send_with_installation(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        authenticated: bool,
        local: Option<&LocalInstallation>,
    ) -> Result<reqwest::Response, String> {
        let base = self
            .base_url
            .as_ref()
            .ok_or_else(|| "Configure a control-plane URL first".to_owned())?;
        let url = base
            .join(path)
            .map_err(|_| "Invalid control-plane endpoint".to_owned())?;
        let token = if authenticated {
            Some(
                self.access_token
                    .as_deref()
                    .ok_or_else(|| "Sign in to the configured control plane first".to_owned())?,
            )
        } else if path == "v1/mdns-ssh/connect" {
            // Attach account session only if signed in so audits can identify the caller without gating token users.
            self.access_token.as_deref()
        } else {
            None
        };
        let proof_header = if let Some(local) = local {
            let mut proof = reqwest::header::HeaderValue::from_str(&local.proof)
                .map_err(|_| "Invalid local device proof".to_owned())?;
            proof.set_sensitive(true);
            Some((local.device_id.as_str(), proof))
        } else {
            None
        };
        let max_attempts = if is_retryable_control_plane_request(&method, path) {
            3
        } else {
            1
        };
        let mut transport_failed = false;
        for attempt in 0..max_attempts {
            let client = ipv4_read_retry(&method, &url, attempt, transport_failed)
                .unwrap_or(&self.client);
            let mut request = client.request(method.clone(), url.clone());
            if max_attempts > 1 {
                // Three attempts and both backoffs fit within the usual 30s budget.
                request = request.timeout(std::time::Duration::from_secs(9));
            }
            if let Some((device_id, ref proof)) = proof_header {
                request = request
                    .header("x-aixnn-device-id", device_id)
                    .header("x-aixnn-install-proof", proof.clone());
            }
            if path == "v1/temporary-access/connect" || path == "v1/mdns-ssh/connect" {
                request = request.timeout(std::time::Duration::from_secs(75));
            }
            if let Some(ref payload) = body {
                request = request.json(payload);
            }
            if let Some(token) = token {
                request = request.bearer_auth(token);
            }
            match request.send().await {
                Ok(response) if response.status().is_success() => return Ok(response),
                Ok(response)
                    if is_transient_gateway_status(response.status())
                        && attempt + 1 < max_attempts =>
                {
                    // 网关 502/503/504 多发生于后端滚动重启或边缘代理抖动，短暂退避后自动重试。
                    tokio::time::sleep(std::time::Duration::from_millis(300 * (1u64 << attempt)))
                        .await;
                }
                Ok(response) => return Err(response_failure(response).await),
                Err(_) if attempt + 1 < max_attempts => {
                    transport_failed = true;
                    tokio::time::sleep(std::time::Duration::from_millis(300 * (1u64 << attempt)))
                        .await;
                }
                Err(_) => return Err("Unable to reach the configured control plane".to_owned()),
            }
        }
        Err("Unable to reach the configured control plane".to_owned())
    }
    async fn request_with_token(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        token: &str,
    ) -> Result<reqwest::Response, String> {
        let base = self
            .base_url
            .as_ref()
            .ok_or_else(|| "Configure a control-plane URL first".to_owned())?;
        let url = base
            .join(path)
            .map_err(|_| "Invalid control-plane endpoint".to_owned())?;
        let mut request = self.client.request(method, url).bearer_auth(token);
        if let Some(payload) = body {
            request = request.json(&payload);
        }
        let response = request
            .send()
            .await
            .map_err(|_| "Unable to reach the configured control plane".to_owned())?;
        if response.status().is_success() {
            Ok(response)
        } else {
            Err(response_failure(response).await)
        }
    }
}

fn validate_relay_candidate(value: &str) -> Result<SocketAddr, String> {
    let address = value
        .parse::<SocketAddr>()
        .map_err(|_| "Control plane returned invalid relay candidate".to_owned())?;
    if address.ip().is_unspecified() || address.port() == 0 {
        return Err("Control plane returned unroutable relay candidate".into());
    }
    Ok(address)
}

async fn resolve_turn_server(url: &str) -> Result<SocketAddr, String> {
    let authority = url
        .strip_prefix("turn:")
        .ok_or_else(|| "TURN URL must use the turn: scheme".to_owned())?;
    let (host_port, query) = authority.split_once('?').unwrap_or((authority, ""));
    if !query.is_empty()
        && query.split('&').any(|part| {
            let (key, value) = part.split_once('=').unwrap_or((part, ""));
            key == "transport" && !value.eq_ignore_ascii_case("udp")
        })
    {
        return Err("TURN URL must use UDP transport".into());
    }
    if host_port.is_empty() || host_port.len() > 512 || host_port.contains(['/', '#', ' ']) {
        return Err("TURN URL has an invalid server authority".into());
    }
    let mut addresses = tokio::net::lookup_host(host_port)
        .await
        .map_err(|_| "TURN server DNS resolution failed".to_owned())?;
    addresses
        .find(|address| address.port() != 0)
        .ok_or_else(|| "TURN URL has no usable server address".to_owned())
}

fn validate_turn_candidate(value: &str) -> Result<SocketAddr, String> {
    let address = value
        .parse::<SocketAddr>()
        .map_err(|_| "Control plane returned invalid TURN candidate".to_owned())?;
    let public = match address.ip() {
        std::net::IpAddr::V4(ip) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_private()
                && !ip.is_link_local()
        }
        std::net::IpAddr::V6(ip) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && (ip.segments()[0] & 0xfe00) != 0xfc00
                && (ip.segments()[0] & 0xffc0) != 0xfe80
        }
    };
    if address.port() == 0 || !public {
        return Err("Control plane returned unroutable TURN candidate".into());
    }
    Ok(address)
}

fn validate_relay_route(value: &str) -> Result<String, String> {
    if !(16..=256).contains(&value.len())
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err("Control plane returned invalid relay route".into());
    }
    Ok(value.to_owned())
}

fn valid_direct_session_id(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            matches!(index, 8 | 13 | 18 | 23) && byte == b'-'
                || !matches!(index, 8 | 13 | 18 | 23) && byte.is_ascii_hexdigit()
        })
}

fn validate_discovered_endpoint(
    candidate: &str,
    certificate_der_b64: &str,
    fingerprint: &str,
    expires_at: DateTime<Utc>,
) -> Result<(SocketAddr, Vec<u8>), String> {
    let address = candidate
        .parse::<SocketAddr>()
        .map_err(|_| "Control plane returned invalid direct candidate")?;
    let local = match address {
        std::net::SocketAddr::V4(ip) => {
            ip.ip().is_loopback() || ip.ip().is_private() || ip.ip().is_link_local()
        }
        std::net::SocketAddr::V6(ip) => {
            ip.ip().is_loopback()
                || (ip.ip().segments()[0] & 0xfe00) == 0xfc00
                || ((ip.ip().segments()[0] & 0xffc0) == 0xfe80 && ip.scope_id() != 0)
        }
    };
    let public = match address.ip() {
        std::net::IpAddr::V4(ip) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_private()
                && !ip.is_link_local()
        }
        std::net::IpAddr::V6(ip) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && (ip.segments()[0] & 0xfe00) != 0xfc00
                && (ip.segments()[0] & 0xffc0) != 0xfe80
        }
    };
    if !local && !public {
        return Err("Control plane returned an invalid direct candidate".into());
    }
    let certificate_der = URL_SAFE_NO_PAD
        .decode(certificate_der_b64)
        .map_err(|_| "Control plane returned invalid device certificate")?;
    let now = Utc::now();
    if certificate_der.len() < 64
        || certificate_der.len() > 24 * 1024
        || expires_at <= now
        || expires_at > now + Duration::minutes(5)
        || fingerprint.len() != 64
        || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
        || format!("{:x}", Sha256::digest(&certificate_der)) != fingerprint.to_ascii_lowercase()
    {
        return Err("Control plane endpoint certificate validation failed".into());
    }
    Ok((address, certificate_der))
}

fn connection_failure(code: &str) -> Option<&'static str> {
    match code {
        "primary_device_required" => Some("Set a primary device in Settings > Security before connecting to your other devices. A phone is recommended."),
        "primary_device_unavailable" => Some("Your primary device is unavailable. Verify your email in Settings > Security > Primary device to change it."),
        "primary_device_switch_required" => Some(PRIMARY_DEVICE_SWITCH_MESSAGE),
        "credential_reissue_required" => Some(CREDENTIAL_REISSUE_MESSAGE),
        "web_ssh_primary_unsupported" => Some("WebSSH links are unavailable for accounts with a primary device. Connect using the signed-in app instead."),
        "primary_approval_pending" => Some(PRIMARY_PENDING),
        "primary_approval_denied" => Some(PRIMARY_DENIED),
        "primary_approval_limit_reached" => Some("The approval list is full. Revoke an unused approval on the primary device or try again when pending requests expire."),
        "primary_approval_expired" | "primary_approval_required" => Some("Primary device approval is required. Request approval again and retry after it is granted."),
        "approval_protocol_required" => Some("Update the connecting app to a version that supports primary device approval."),
        "primary_verification_required" => Some("Verify your account before changing the primary device or approving access. Sign in again if you use email codes."),
        "recent_signin_required" => Some("Sign in again with an email code, then retry."),
        "primary_recovery_invalid" => Some("primary_recovery_invalid"),
        "step_up_required" => Some("The password or authenticator code is incorrect. Check your details and retry."),
        "device_not_ready" => Some(
            "Target device is not ready. Open the target app and enable receiving connections.",
        ),
        "device_offline" => Some(
            "Target device is offline. Keep the target app running and connected to the internet.",
        ),
        "connection_not_accepted" => {
            Some("Connection was declined or not accepted within 60 seconds. Please try again.")
        }
        _ => None,
    }
}
// Forward only a validated duration to the desktop recovery controller.
// Never include a server-supplied response body or raw header in an IPC error.
fn connection_retry_after(value: &str, now: DateTime<Utc>) -> Option<u32> {
    let value = value.trim();
    let seconds = if value.bytes().all(|b| b.is_ascii_digit()) {
        value.parse::<u64>().ok()?
    } else {
        let deadline = DateTime::parse_from_rfc2822(value).ok()?.with_timezone(&Utc);
        (deadline - now).num_seconds().max(0) as u64 + 1
    };
    // Fit the JavaScript timer range even on 32-bit clients.
    Some(seconds.clamp(1, 2_147_000) as u32)
}

async fn response_failure(mut response: reqwest::Response) -> String {
    let status = response.status();
    if status == StatusCode::TOO_MANY_REQUESTS
        && ["/v1/temporary-access/connect", "/v1/device-invitations"]
            .iter()
            .any(|path| response.url().path().ends_with(path))
    {
        if let Some(wait) = response.headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|raw| connection_retry_after(raw, Utc::now()))
        {
            return format!("{} retry_after={wait}", response_error(status));
        }
    }
    if status == StatusCode::CONFLICT || status == StatusCode::UNAUTHORIZED {
        let mut bytes = Vec::new();
        while let Ok(Some(chunk)) = response.chunk().await {
            if bytes.len() + chunk.len() > 2048 {
                return response_error(status);
            }
            bytes.extend_from_slice(&chunk);
        }
        if let Ok(body) = serde_json::from_slice::<Value>(&bytes) {
            if status == StatusCode::CONFLICT {
                if let Some(message) = body["error"].as_str().and_then(connection_failure) {
                    return message.into();
                }
            } else if body["error"].as_str() == Some("credential_unauthorized") {
                // 仅当服务端明确返回设备凭据鉴权失败标识时才映射为安全码/密码错误，
                // 其余 401（如会话失效）保留标准状态码格式，以维持账号登出检测逻辑不变。
                return "Device security code or password is invalid or expired".into();
            }
        }
    }
    response_error(status)
}
fn response_error(status: StatusCode) -> String {
    format!("Control plane request failed ({})", status.as_u16())
}
fn path_id(value: &str) -> Result<String, String> {
    if value.is_empty() || value.len() > 200 || value.contains(['/', '?', '#']) {
        Err("Invalid identifier".into())
    } else {
        Ok(urlencoding(value))
    }
}
fn urlencoding(value: &str) -> String {
    value
        .bytes()
        .flat_map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                vec![byte as char]
            }
            _ => format!("%{:02X}", byte).chars().collect(),
        })
        .collect()
}

pub fn validate_base_url(raw: &str) -> Result<Url, String> {
    let mut url = Url::parse(raw.trim())
        .map_err(|_| "Control-plane URL must be a valid absolute URL".to_owned())?;
    if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none() {
        return Err("Control-plane URL must use http(s) and include a host".into());
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("Control-plane URL cannot include credentials, query, or fragment".into());
    }
    if url.scheme() == "http"
        && !matches!(
            url.host_str(),
            Some("localhost") | Some("127.0.0.1") | Some("::1")
        )
    {
        return Err("Use HTTPS except for loopback development URLs".into());
    }
    url.set_path(&format!("{}/", url.path().trim_end_matches('/')));
    Ok(url)
}

fn validated_relay_websocket_url(value: Option<String>) -> Result<Option<String>, String> {
    if let Some(url) = &value {
        crate::opaque_relay_ws::validate_url(url)
            .map_err(|_| "Control plane returned invalid relay WebSocket URL".to_owned())?;
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    #[test]
    fn approval_wait_tracks_only_the_original_live_scope() {
        let mut wait = ApprovalWait {
            source: "source",
            target: "target",
            capability: " DEVICE.CONNECT ",
            tool: Some(" Control_MCP "),
            id: None,
        };
        let row = |id: &str, state: &str| -> PrimaryDeviceRequest {
            serde_json::from_value(json!({
                "id": id, "source_device_id":"source", "source_display_name":"A",
                "target_device_id":"target", "target_display_name":"B", "state":state,
                "scope":{"capability":"device.connect", "requested_tool":"aix_control"}
            }))
            .unwrap()
        };
        let mut other = row("other", "approved");
        other.scope.requested_tool = Some("files".into());
        let mut once = row("once", "approved");
        once.one_time = true;
        let mut foreign = row("foreign", "approved");
        foreign.source_device_id = "someone else".into();
        assert_eq!(
            wait.approved(&[other, once, foreign, row("live", "pending")]),
            Ok(false)
        );
        assert_eq!(
            wait.approved(&[row("replacement", "approved")]),
            Err(PRIMARY_EXPIRED.into())
        );
        assert_eq!(wait.approved(&[row("live", "approved")]), Ok(true));
        assert_eq!(
            wait.approved(&[row("live", "denied")]),
            Err(PRIMARY_DENIED.into())
        );
        assert_eq!(wait.approved(&[]), Err(PRIMARY_EXPIRED.into()));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn mac_startup_proof_is_local_and_does_not_enable_endpoints() {
        let mut client = ControlPlaneClient::default();
        let id = "000111222333";
        let identity = || crate::installation_identity::InstallationIdentity {
            device_id: id.into(),
            proof: "startup-proof".into(),
            is_new_install: false,
        };
        client.set_local_device_id(id.into());
        client.reuse_startup_identity(identity());
        assert!(client.startup_installation.is_none());
        client.access_token = Some("session".into());
        client.expires_at = Some(Utc::now() + chrono::Duration::minutes(5));
        client.reuse_startup_identity(identity());
        assert_eq!(client.installation_proof(id).unwrap(), "startup-proof");
        assert!(client.device_install_proofs.is_empty());
        assert!(client.primary_request_client().startup_installation.is_none());
        let reader = client.primary_status_reader();
        assert_eq!(reader.local_installation().unwrap().proof, "startup-proof");
        assert!(reader.device_install_proofs.is_empty());
        client.record_device_proof(id.into(), "registered".into());
        assert!(client.startup_installation.is_none());
        assert_eq!(client.primary_status_reader().local_installation().unwrap().proof, "registered");
        client.device_install_proofs.clear();
        client.reuse_startup_identity(identity());
        client.set_local_device_id("000999888777".into());
        assert!(client.startup_installation.is_none());
        client.reuse_startup_identity(identity());
        assert!(client.startup_installation.is_none());
        client.set_local_device_id(id.into());
        client.reuse_startup_identity(identity());
        client.clear_session();
        assert!(client.startup_installation.is_none());
    }

    #[test]
    fn set_local_device_id_invalidates_epoch_on_rotation() {
        let mut client = ControlPlaneClient::default();
        client.set_local_device_id("000111222333".into());
        let cloned = client.primary_request_client();
        assert!(cloned.account_epoch_live());
        // Setting the same device ID keeps the epoch alive.
        client.set_local_device_id("000111222333".into());
        assert!(cloned.account_epoch_live());
        // Rotating to a new device ID invalidates any in-flight cloned client immediately.
        client.set_local_device_id("000999888777".into());
        assert!(!cloned.account_epoch_live());
    }

    #[tokio::test]
    async fn slow_temporary_access_poll_does_not_block_receiver_or_return_stale_data() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let shared = tokio::sync::Mutex::new(ControlPlaneClient {
            base_url: Some(Url::parse(&format!("http://{address}/")).unwrap()),
            access_token: Some("test-token".into()),
            expires_at: Some(Utc::now() + chrono::Duration::minutes(5)),
            ..ControlPlaneClient::with_http_client(Client::builder().no_proxy().build().unwrap())
        });
        for change_account in [false, true] {
            let poll = ControlPlaneClient::temporary_access(&shared, "device".into());
            let server = async {
                let (socket, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(socket);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                assert!(line.starts_with("GET /v1/devices/device/temporary-access "));
                let mut client = shared.try_lock().expect("receiver blocked by HTTP poll");
                if change_account {
                    client.invalidate_account_epoch();
                }
                drop(client);
                stream.get_mut().write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]",
                ).await.unwrap();
            };
            let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(poll, server)
            }).await.unwrap();
            if change_account {
                assert_eq!(result.err().as_deref(), Some("Control plane account changed"));
            } else {
                assert!(result.unwrap().is_empty());
            }
        }
    }

    #[tokio::test]
    async fn poll_primary_approval_retries_transient_503_and_falls_back_on_404() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Scenario 1: lightweight endpoint returns 503 once, then pending, then approved.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let responses = [
                (503, r#"{"error":"service_unavailable"}"#),
                (200, r#"{"request_id":"req-1","state":"pending"}"#),
                (200, r#"{"request_id":"req-1","state":"approved"}"#),
            ];
            for (status, body) in responses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                let req = std::str::from_utf8(&buf[..n]).unwrap();
                assert!(req.starts_with("POST /v1/device-control/requests/status "));
                let resp = format!(
                    "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        let client = ControlPlaneClient {
            base_url: Some(Url::parse(&format!("http://{address}/")).unwrap()),
            access_token: Some("tok".into()),
            expires_at: Some(Utc::now() + chrono::Duration::minutes(5)),
            ..Default::default()
        };
        let local = LocalInstallation {
            device_id: "source".into(),
            proof: "proof".into(),
        };
        client
            .poll_primary_approval(
                &local,
                "target",
                "device.connect",
                Some("files"),
                std::time::Duration::from_secs(5),
                std::time::Duration::from_millis(10),
            )
            .await
            .unwrap();
        server.await.unwrap();

        // Scenario 2: older control plane returns 404 on lightweight endpoint -> falls back to status.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let fallback_body = json!({
            "primary_device_id": "primary",
            "primary_device_name": "Phone",
            "is_primary": false,
            "eligible": true,
            "password_configured": true,
            "totp_enabled": false,
            "devices": [],
            "requests": [{
                "id": "req-fallback",
                "source_device_id": "source",
                "source_display_name": "Laptop",
                "target_device_id": "target",
                "target_display_name": "Desktop",
                "state": "approved",
                "scope": { "capability": "device.connect", "requested_tool": "files" }
            }]
        })
        .to_string();
        let server = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = s1.read(&mut buf).await.unwrap();
            assert!(std::str::from_utf8(&buf[..n])
                .unwrap()
                .starts_with("POST /v1/device-control/requests/status "));
            s1.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let (mut s2, _) = listener.accept().await.unwrap();
            let n2 = s2.read(&mut buf).await.unwrap();
            assert!(std::str::from_utf8(&buf[..n2])
                .unwrap()
                .starts_with("POST /v1/me/primary-device/status "));
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{fallback_body}",
                fallback_body.len()
            );
            s2.write_all(resp.as_bytes()).await.unwrap();
        });
        let mut client = ControlPlaneClient {
            base_url: Some(Url::parse(&format!("http://{address}/")).unwrap()),
            access_token: Some("tok".into()),
            expires_at: Some(Utc::now() + chrono::Duration::minutes(5)),
            ..Default::default()
        };
        // Note: `primary_device_status` calls `self.local_installation()`; for this fallback test
        // we verify `primary_approval_request_status` returns Ok(None) on 404 directly, and
        // `ApprovalWait::approved` parses the fallback status body.
        assert!(client
            .primary_approval_request_status(&local, "target", "device.connect", Some("files"), None)
            .await
            .unwrap()
            .is_none());
        let parsed: PrimaryDeviceStatus = client
            .request(
                Method::POST,
                "v1/me/primary-device/status",
                Some(json!({"pending_only": false, "device_id": "source", "install_proof": "proof"})),
                true,
            )
            .await
            .unwrap();
        let mut wait = ApprovalWait {
            source: "source",
            target: "target",
            capability: "device.connect",
            tool: Some("files"),
            id: None,
        };
        assert_eq!(wait.approved(&parsed.requests), Ok(true));
        let _ = &mut client;
        server.await.unwrap();
    }

    #[tokio::test]
    async fn managed_relay_assignment_uses_exact_node_and_never_downgrades_failures() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let expiry = Utc::now() + chrono::Duration::minutes(5);
        let registration = URL_SAFE_NO_PAD.encode([0u8; 40]);
        let valid = json!({"mode":"managed","relay_node_id":"00000000-0000-4000-8000-000000000001","relay_candidate":"127.0.0.1:9010","relay_websocket_url":"ws://127.0.0.1:8080/v1/relay/ws","relay_registration":registration,"expires_at":expiry});
        for (status, body, expected) in [
            (200, json!({"mode":"legacy"}), 0),
            (404, json!({}), 0),
            (403, json!({}), -1),
            (503, json!({}), -1),
            (200, valid.clone(), 1),
            (
                200,
                {
                    let mut value = valid.clone();
                    value["relay_websocket_url"] = json!("ws://untrusted.example/ws");
                    value
                },
                -1,
            ),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 4096];
                let received = stream.read(&mut request).await.unwrap();
                let text = std::str::from_utf8(&request[..received]).unwrap();
                assert!(text.starts_with("POST /v1/devices/test-device/relay-assignment "));
                assert!(text
                    .to_ascii_lowercase()
                    .contains("authorization: bearer fixture-proof"));
                let body = body.to_string();
                let response=format!("HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
                stream.write_all(response.as_bytes()).await.unwrap();
            });
            let mut client = ControlPlaneClient {
                base_url: Some(Url::parse(&format!("http://{address}/")).unwrap()),
                ..Default::default()
            };
            client
                .device_install_proofs
                .insert("test-device".into(), "fixture-proof".into());
            let result = client
                .assign_device_relay("test-device", "relay-fixture", expiry)
                .await;
            match expected {
                0 => assert!(result.unwrap().is_none()),
                1 => {
                    let assigned = result.unwrap().unwrap();
                    assert_eq!(assigned.address, "127.0.0.1:9010".parse().unwrap());
                    assert_eq!(assigned.route, "relay-fixture");
                    assert_eq!(assigned.expires_at, expiry);
                    assert_eq!(assigned.node_id, "00000000-0000-4000-8000-000000000001");
                }
                _ => assert!(result.is_err()),
            }
            server.await.unwrap();
        }
    }

    #[test]
    fn replacing_signed_in_account_invalidates_receiver_epoch() {
        let mut client = ControlPlaneClient::default();
        let expiry = Utc::now() + chrono::Duration::minutes(1);
        client
            .set_session("first".into(), "owner".into(), expiry)
            .unwrap();
        let epoch = client.account_epoch.clone();
        client
            .set_session("next".into(), "other".into(), expiry)
            .unwrap();
        assert!(!epoch.load(std::sync::atomic::Ordering::Acquire));
        let epoch = client.account_epoch.clone();
        client.clear_session();
        assert!(!epoch.load(std::sync::atomic::Ordering::Acquire));
    }
    #[test]
    fn device_credential_scope_requires_same_authenticated_origin_and_account() {
        let mut client = ControlPlaneClient {
            access_token: Some("test-session".into()),
            expires_at: Some(Utc::now() + chrono::Duration::minutes(1)),
            account_id: Some("owner".into()),
            ..Default::default()
        };
        let scope = client.credential_scope().unwrap();
        assert!(client.require_credential_scope(Some(&scope)).is_ok());
        client.account_id = Some("other".into());
        assert!(client.require_credential_scope(Some(&scope)).is_err());
        client.account_id = Some("owner".into());
        client.base_url = Url::parse("https://elsewhere.test").ok();
        assert!(client.require_credential_scope(Some(&scope)).is_err());
        assert!(client.require_credential_scope(None).is_err());
    }
    #[test]
    fn remote_device_presence_supports_old_servers_without_inventing_liveness() {
        let original = serde_json::json!({
            "id": "123456", "display_name": "Test device", "status": "active",
            "last_seen_at": "2026-10-24T00:00:00Z", "claimed_at": null
        });
        let old: RemoteDevice = serde_json::from_value(original.clone()).unwrap();
        assert_eq!(old.online, None);
        assert_eq!(
            serde_json::to_value(old).unwrap()["online"],
            serde_json::Value::Null
        );
        for online in [
            serde_json::Value::Null,
            serde_json::json!(false),
            serde_json::json!(true),
        ] {
            let mut value = original.clone();
            value["online"] = online.clone();
            let device: RemoteDevice = serde_json::from_value(value).unwrap();
            assert_eq!(device.online, online.as_bool());
            let visible = serde_json::to_value(device).unwrap();
            assert_eq!(visible["online"], online);
            assert_eq!(visible["status"], "active");
            assert_eq!(visible["last_seen_at"], original["last_seen_at"]);
        }
        let mut invalid = original;
        invalid["online"] = serde_json::json!("true");
        assert!(serde_json::from_value::<RemoteDevice>(invalid).is_err());
    }

    #[tokio::test]
    async fn connection_conflicts_use_reviewed_messages_without_exposing_server_text() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for (status, body, expected) in [
            (
                409,
                r#"{"error":"device_not_ready"}"#,
                "Target device is not ready. Open the target app and enable receiving connections.",
            ),
            (
                409,
                r#"{"error":"connection_not_accepted"}"#,
                "Connection was declined or not accepted within 60 seconds. Please try again.",
            ),
            (
                409,
                r#"{"error":"primary_approval_pending"}"#,
                PRIMARY_PENDING,
            ),
            (
                409,
                r#"{"error":"primary_verification_required"}"#,
                "Verify your account before changing the primary device or approving access. Sign in again if you use email codes.",
            ),
            (
                409,
                r#"{"error":"untrusted server text"}"#,
                "Control plane request failed (409)",
            ),
            (
                401,
                r#"{"error":"device_not_ready"}"#,
                "Control plane request failed (401)",
            ),
            (
                401,
                r#"{"error":"credential_unauthorized"}"#,
                "Device security code or password is invalid or expired",
            ),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let worker = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0; 4096];
                assert!(socket.read(&mut request).await.unwrap() > 0);
                let response = format!("HTTP/1.1 {status} Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                socket.write_all(response.as_bytes()).await.unwrap();
            });
            let response = reqwest::Client::new()
                .get(format!("http://{address}"))
                .send()
                .await
                .unwrap();
            assert_eq!(super::response_failure(response).await, expected);
            worker.await.unwrap();
        }
    }

    use super::*;
    #[test]
    fn ipv4_fallback_only_retries_official_reads_after_transport_errors() {
        let url = Url::parse("https://aixnn.com/v1/auth/me").unwrap();
        let other = Url::parse("https://example.org/v1/auth/me").unwrap();
        assert!(ipv4_read_retry(&Method::GET, &url, 1, true).is_some());
        assert!(ipv4_read_retry(&Method::GET, &url, 1, false).is_none());
        assert!(ipv4_read_retry(&Method::GET, &url, 0, true).is_none());
        assert!(ipv4_read_retry(&Method::GET, &url, 2, true).is_none());
        assert!(ipv4_read_retry(&Method::POST, &url, 1, true).is_none());
        assert!(ipv4_read_retry(&Method::GET, &other, 1, true).is_none());
    }

    #[test]
    fn validates_https_and_loopback() {
        assert_eq!(
            validate_base_url("https://control.example.test/api")
                .unwrap()
                .as_str(),
            "https://control.example.test/api/"
        );
        assert!(validate_base_url("http://127.0.0.1:8080").is_ok());
    }
    #[test]
    fn rejects_unsafe_or_ambiguous_urls() {
        for raw in [
            "",
            "ftp://example.test",
            "http://example.test",
            "https://user:pass@example.test",
            "https://example.test/?x=1",
            "https://example.test/#x",
        ] {
            assert!(validate_base_url(raw).is_err(), "{raw}");
        }
    }
    #[test]
    fn identifiers_cannot_escape_a_path() {
        assert!(path_id("a/b").is_err());
        assert_eq!(path_id("AX 1").unwrap(), "AX%201");
    }
    #[tokio::test]
    async fn connection_backoff_only_accepts_retry_after_on_connection_limits() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for (path, expected) in [
            ("/v1/temporary-access/connect", "Control plane request failed (429) retry_after=83"),
            ("/v1/device-invitations", "Control plane request failed (429) retry_after=83"),
            ("/v1/another", "Control plane request failed (429)"),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let worker = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0; 4096];
                assert!(socket.read(&mut request).await.unwrap() > 0);
                socket.write_all(b"HTTP/1.1 429 Error\r\nRetry-After: 83\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
            });
            let response = reqwest::Client::new()
                .post(format!("http://{address}{path}"))
                .send()
                .await
                .unwrap();
            assert_eq!(response_failure(response).await, expected);
            worker.await.unwrap();
        }
    }

    #[test]
    fn connection_backoff_parses_only_durations_and_http_dates() {
        let now = DateTime::parse_from_rfc2822("Sun, 06 Nov 1994 08:49:00 GMT").unwrap().with_timezone(&Utc);
        assert_eq!(connection_retry_after(" 73 ", now), Some(73));
        assert_eq!(connection_retry_after("Sun, 06 Nov 1994 08:49:37 GMT", now), Some(38));
        assert_eq!(connection_retry_after("0", now), Some(1));
        assert_eq!(connection_retry_after("99999999", now), Some(2_147_000));
        assert_eq!(connection_retry_after("15; untrusted", now), None);
        assert_eq!(connection_retry_after("-200", now), None);
    }

    #[test]
    fn remote_errors_are_status_only_and_never_echo_response_content() {
        assert_eq!(
            response_error(StatusCode::UNAUTHORIZED),
            "Control plane request failed (401)"
        );
        assert_eq!(
            response_error(StatusCode::INTERNAL_SERVER_ERROR),
            "Control plane request failed (500)"
        );
    }
    #[test]
    fn issue_request_matches_control_plane_wire_shape() {
        let request = IssueRemoteSessionGrantRequest {
            grant_id: "11111111-1111-1111-1111-111111111111".into(),
            device_id: "AX-3817-6420".into(),
            capability: "ssh.terminal".into(),
            local_confirmation: true,
            nonce: "nonce-for-one-request".into(),
        };
        assert_eq!(
            serde_json::to_value(request).unwrap(),
            json!({
                "grant_id": "11111111-1111-1111-1111-111111111111",
                "device_id": "AX-3817-6420",
                "capability": "ssh.terminal",
                "local_confirmation": true,
                "nonce": "nonce-for-one-request",
            })
        );
    }
    #[test]
    fn browser_visible_session_state_cannot_contain_bearer_artifact() {
        let state = RemoteSessionGrantState {
            id: "session-4".into(),
            expires_at: Utc::now(),
            state: "issued",
        };
        let visible = serde_json::to_string(&state).unwrap();
        assert!(!visible.contains("super-secret-session-grant"));
        assert!(!visible.contains("session_grant"));
    }
    #[test]
    fn browser_visible_endpoint_readiness_contains_no_transport_material() {
        let visible =
            serde_json::to_string(&DirectEndpointReadinessState { state: "stale" }).unwrap();
        assert_eq!(visible, r#"{"state":"stale"}"#);
        for forbidden in [
            "candidate",
            "certificate",
            "fingerprint",
            "session_grant",
            "nonce",
            "token",
        ] {
            assert!(!visible.contains(forbidden), "{forbidden}");
        }
    }

    #[test]
    fn direct_session_identity_requires_canonical_uuid_shape() {
        assert!(valid_direct_session_id(
            "11111111-1111-1111-1111-111111111111"
        ));
        for value in [
            "11111111111111111111111111111111",
            "11111111-1111-1111-1111-11111111111z",
            "11111111-1111-1111-1111-111111111111-extra",
        ] {
            assert!(!valid_direct_session_id(value), "{value}");
        }
    }

    #[tokio::test]
    async fn turn_url_requires_udp_and_resolves_hostnames() {
        assert_eq!(
            resolve_turn_server("turn:127.0.0.1:3478?transport=udp")
                .await
                .unwrap(),
            "127.0.0.1:3478".parse().unwrap()
        );
        assert!(resolve_turn_server("turn:127.0.0.1:3478?transport=tcp")
            .await
            .is_err());
    }

    #[test]
    fn discovered_endpoint_parsing_accepts_legacy_candidate_only() {
        assert_eq!(
            legacy_compatible_endpoint_candidates(Vec::new(), Some("127.0.0.1:4444".into()),),
            vec!["127.0.0.1:4444"]
        );
        assert_eq!(
            legacy_compatible_endpoint_candidates(
                vec!["192.168.1.10:4444".into(), "10.0.0.8:4444".into()],
                Some("127.0.0.1:4444".into()),
            ),
            vec!["192.168.1.10:4444", "10.0.0.8:4444"]
        );
    }

    #[test]
    fn discovered_endpoint_candidate_policy_matches_backend() {
        let der = vec![7_u8; 80];
        let encoded = URL_SAFE_NO_PAD.encode(&der);
        let fingerprint = format!("{:x}", Sha256::digest(&der));
        for candidate in [
            "127.0.0.1:4444",
            "10.0.0.1:4444",
            "172.16.0.1:4444",
            "192.168.1.1:4444",
            "169.254.1.1:4444",
            "[fd00::1]:4444",
            "[::1]:4444",
            "[fe80::1%5]:4444",
        ] {
            assert!(
                validate_discovered_endpoint(
                    candidate,
                    &encoded,
                    &fingerprint,
                    Utc::now() + Duration::minutes(1)
                )
                .is_ok(),
                "{candidate}"
            );
        }
        for candidate in [
            "0.0.0.0:4444",
            "[fe80::1]:4444",
            "[::]:4444",
            "not-a-socket",
        ] {
            assert!(
                validate_discovered_endpoint(
                    candidate,
                    &encoded,
                    &fingerprint,
                    Utc::now() + Duration::minutes(1)
                )
                .is_err(),
                "{candidate}"
            );
        }
        assert!(validate_discovered_endpoint(
            "8.8.8.8:4444",
            &encoded,
            &fingerprint,
            Utc::now() + Duration::minutes(1)
        )
        .is_ok());
    }

    #[test]
    fn discovered_endpoint_candidate_sets_validate_each_route() {
        let der = vec![9_u8; 96];
        let encoded = URL_SAFE_NO_PAD.encode(&der);
        let fingerprint = format!("{:x}", Sha256::digest(&der));
        let candidates = ["192.168.1.10:4444", "10.0.0.8:4444", "127.0.0.1:4444"];
        let addresses = candidates
            .iter()
            .map(|candidate| {
                validate_discovered_endpoint(
                    candidate,
                    &encoded,
                    &fingerprint,
                    Utc::now() + Duration::minutes(1),
                )
                .unwrap()
                .0
            })
            .collect::<Vec<_>>();
        assert_eq!(addresses.len(), 3);
        assert_eq!(addresses[0].port(), addresses[2].port());
    }

    #[test]
    fn discovered_endpoint_rejects_bad_certificate_pin_and_unbounded_expiry() {
        let der = vec![7_u8; 80];
        let encoded = URL_SAFE_NO_PAD.encode(&der);
        let fingerprint = format!("{:x}", Sha256::digest(&der));
        assert!(validate_discovered_endpoint(
            "127.0.0.1:4444",
            &encoded,
            &"0".repeat(64),
            Utc::now() + Duration::minutes(1)
        )
        .is_err());
        assert!(validate_discovered_endpoint(
            "127.0.0.1:4444",
            &encoded,
            &fingerprint,
            Utc::now() + Duration::minutes(6)
        )
        .is_err());
        assert!(validate_discovered_endpoint(
            "127.0.0.1:4444",
            &encoded,
            &fingerprint,
            Utc::now() - Duration::seconds(1)
        )
        .is_err());
    }
    #[test]
    fn browser_visible_turn_state_cannot_contain_credential_material() {
        let state = TurnCredentialState {
            id: "turn-1".into(),
            expires_at: Utc::now(),
            state: "native_turn_ready",
        };
        let visible = serde_json::to_string(&state).unwrap();
        assert!(!visible.contains("credential"));
        assert!(!visible.contains("username"));
        assert!(!visible.contains("turn:example"));
    }

    #[tokio::test]
    async fn desktop_pending_sessions_use_the_same_native_only_boundaries() {
        let mut client = ControlPlaneClient::default();
        for (id, capability) in [
            ("session-consume", "screen.share"),
            ("session-turn", "desktop.control"),
            ("session-discover", "screen.share"),
        ] {
            client.pending_session_grants.insert(
                id.into(),
                PendingSessionGrant {
                    token: "super-secret-session-grant".into(),
                    access_grant_id: "grant-1".into(),
                    device_id: "AX-1".into(),
                    capability: capability.into(),
                    nonce: "n".into(),
                    expires_at: Utc::now() + chrono::Duration::minutes(1),
                },
            );
        }

        assert!(client
            .consume_session_grant("session-consume")
            .await
            .is_err());
        assert!(!client
            .pending_session_grants
            .contains_key("session-consume"));
        assert!(client.issue_turn_credentials("session-turn").await.is_err());
        assert!(!client.pending_session_grants.contains_key("session-turn"));
        assert!(client
            .discover_direct_endpoint("session-discover")
            .await
            .is_err());
        assert!(!client
            .pending_session_grants
            .contains_key("session-discover"));
    }

    #[tokio::test]
    async fn expired_handle_is_removed_without_attempting_network_or_exposing_token() {
        let mut client = ControlPlaneClient::default();
        client.pending_session_grants.insert(
            "session-1".into(),
            PendingSessionGrant {
                token: "super-secret-session-grant".into(),
                access_grant_id: "grant-1".into(),
                device_id: "AX-1".into(),
                capability: "ssh.terminal".into(),
                nonce: "n".into(),
                expires_at: Utc::now() - chrono::Duration::seconds(1),
            },
        );
        assert_eq!(
            client.consume_session_grant("session-1").await.unwrap_err(),
            "Session grant has expired"
        );
        assert!(!client.pending_session_grants.contains_key("session-1"));
    }

    #[tokio::test]
    async fn owned_device_cache_isolates_accounts_and_clears_on_account_change() {
        let mut client = ControlPlaneClient::default();
        client
            .set_session(
                "tok-a".into(),
                "acc-a".into(),
                Utc::now() + chrono::Duration::hours(1),
            )
            .unwrap();
        {
            let mut cache = client.owned_device_cache.lock().unwrap();
            *cache = Some(OwnedDeviceCache {
                account_id: "acc-a".into(),
                fetched_at: std::time::Instant::now(),
                device_ids: std::collections::HashSet::from(["111111111111".to_owned()]),
            });
        }
        assert!(client.is_owned_device("111111111111").await);
        // 显式失效接口可立即清除同账号设备缓存。
        client.invalidate_owned_device_cache();
        assert!(client.owned_device_cache.lock().unwrap().is_none());
        // 切换账号后必须清空旧账号设备缓存，防止误判为同账号免密设备。
        client
            .set_session(
                "tok-b".into(),
                "acc-b".into(),
                Utc::now() + chrono::Duration::hours(1),
            )
            .unwrap();
        assert!(client.owned_device_cache.lock().unwrap().is_none());
    }

    #[test]
    fn explicit_invitation_requires_a_control_plane_with_target_consent_support() {
        let mut response = json!({
            "access": {
                "id": "invite-id", "device_id": "123456789012", "kind": "invitation",
                "purpose": "Local acceptance", "capabilities": ["device.connect"],
                "expires_at": Utc::now() + Duration::minutes(5),
                "max_uses": 1, "uses": 0, "revoked_at": null, "created_at": Utc::now(),
            },
            "credential": "local-test-invitation"
        });
        assert_eq!(
            finish_device_invitation(serde_json::from_value(response.clone()).unwrap(), true)
                .unwrap_err(),
            UNSUPPORTED_EXPLICIT_CONSENT
        );
        assert!(
            finish_device_invitation(serde_json::from_value(response.clone()).unwrap(), false)
                .is_ok()
        );
        response["supports_explicit_target_confirmation"] = json!(true);
        assert!(finish_device_invitation(serde_json::from_value(response).unwrap(), true).is_ok());
    }

    #[test]
    fn connect_session_expiry_preserves_distinct_advertisement_and_authorization_deadlines() {
        let sentinel = DateTime::parse_from_rfc3339("9999-12-31T23:59:59Z")
            .unwrap()
            .with_timezone(&Utc);
        let fallback = Utc::now() + chrono::Duration::minutes(2);
        let temporary = fallback + chrono::Duration::minutes(1);
        assert_eq!(
            ControlPlaneClient::resolve_connect_session_expiry(
                "device.connect",
                Some(sentinel),
                fallback
            )
            .unwrap(),
            sentinel
        );
        assert_eq!(
            ControlPlaneClient::resolve_connect_session_expiry("device.connect", None, fallback)
                .unwrap(),
            fallback
        );
        assert_eq!(
            ControlPlaneClient::resolve_connect_session_expiry(
                "device.connect",
                Some(temporary),
                fallback
            )
            .unwrap(),
            temporary
        );
        for invalid in [
            fallback - chrono::Duration::minutes(1),
            fallback + chrono::Duration::hours(25),
        ] {
            assert_eq!(
                ControlPlaneClient::resolve_connect_session_expiry(
                    "device.connect",
                    Some(invalid),
                    fallback
                )
                .unwrap_err(),
                "Invalid network session expiry"
            );
        }
        assert_eq!(
            ControlPlaneClient::resolve_connect_session_expiry(
                "network.proxy",
                Some(sentinel),
                fallback
            )
            .unwrap_err(),
            "Invalid network session expiry"
        );
    }

    #[test]
    fn endpoint_material_from_wire_preserves_durable_expiry_and_validates_active_relay() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        use sha2::{Digest, Sha256};

        let sentinel = DateTime::parse_from_rfc3339("9999-12-31T23:59:59Z")
            .unwrap()
            .with_timezone(&Utc);
        let cert_der = vec![7_u8; 80];
        let cert_b64 = URL_SAFE_NO_PAD.encode(&cert_der);
        let cert_fp = format!("{:x}", Sha256::digest(&cert_der));
        let valid_token = URL_SAFE_NO_PAD.encode([7u8; 40]);

        let wire = EndpointWire {
            session_expires_at: Some(sentinel),
            credential_kind: None,
            direct_session_id: "11111111-1111-4111-8111-111111111111".into(),
            authorization_id: "22222222-2222-4222-8222-222222222222".into(),
            candidates: vec!["127.0.0.1:4444".into()],
            candidate: None,
            certificate_der_b64: cert_b64.clone(),
            certificate_fingerprint: cert_fp.clone(),
            expires_at: Utc::now() + chrono::Duration::seconds(90),
            relay_candidate: None,
            relay_route: None,
            relay_registration: None,
            active_relay_registration: Some(valid_token.clone()),
            relay_websocket_url: None,
            turn_candidate: None,
        };

        let material = endpoint_material_from_wire(
            wire,
            "000878223943".into(),
            "22222222-2222-4222-8222-222222222222".into(),
            "0123456789abcdef".into(),
            "device.connect".into(),
            None,
        )
        .unwrap();
        assert_eq!(material.expires_at, sentinel);
        assert_eq!(material.active_relay_registration, Some(valid_token));

        let bad_wire = EndpointWire {
            session_expires_at: Some(sentinel),
            credential_kind: None,
            direct_session_id: "11111111-1111-4111-8111-111111111111".into(),
            authorization_id: "22222222-2222-4222-8222-222222222222".into(),
            candidates: vec!["127.0.0.1:4444".into()],
            candidate: None,
            certificate_der_b64: cert_b64,
            certificate_fingerprint: cert_fp,
            expires_at: Utc::now() + chrono::Duration::seconds(90),
            relay_candidate: None,
            relay_route: None,
            relay_registration: None,
            active_relay_registration: Some("invalid-short-token".into()),
            relay_websocket_url: None,
            turn_candidate: None,
        };
        let err = endpoint_material_from_wire(
            bad_wire,
            "000878223943".into(),
            "22222222-2222-4222-8222-222222222222".into(),
            "0123456789abcdef".into(),
            "device.connect".into(),
            None,
        )
        .err()
        .unwrap();
        assert!(err.contains("active relay registration"));
    }

    /// 启动本地一次性 TCP 桩服务：前 `fail_count` 次返回 502，其后返回 200 JSON，并统计实际请求次数。
    async fn spawn_flaky_gateway(
        fail_count: usize,
    ) -> (
        Url,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = hits.clone();
        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let idx = hits_clone.fetch_add(1, Ordering::SeqCst);
                let resp = if idx < fail_count {
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}"
                };
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        (
            Url::parse(&format!("http://{addr}/")).unwrap(),
            hits,
            handle,
        )
    }

    #[tokio::test]
    async fn retryable_get_recovers_from_transient_502() {
        let (base_url, hits, handle) = spawn_flaky_gateway(2).await;
        let client = ControlPlaneClient {
            base_url: Some(base_url),
            ..Default::default()
        };
        let res = client.send(Method::GET, "v1/test", None, false).await;
        handle.abort();
        assert!(
            res.is_ok(),
            "expected GET to recover from two 502 responses"
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn retryable_idempotent_post_recovers_from_transient_502() {
        let (base_url, hits, handle) = spawn_flaky_gateway(2).await;
        let client = ControlPlaneClient {
            base_url: Some(base_url),
            ..Default::default()
        };
        let res = client
            .send(
                Method::POST,
                "v1/me/primary-device/status",
                Some(json!({})),
                false,
            )
            .await;
        handle.abort();
        assert!(
            res.is_ok(),
            "expected idempotent status POST to recover from two 502 responses"
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn claim_is_never_replayed_after_gateway_failure() {
        let (base_url, hits, handle) = spawn_flaky_gateway(1).await;
        let client = ControlPlaneClient {
            base_url: Some(base_url),
            ..Default::default()
        };
        let result = client
            .send(Method::POST, "v1/devices/123/claim", None, false)
            .await;
        handle.abort();
        assert!(result.is_err());
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn non_idempotent_post_does_not_retry_502() {
        let (base_url, hits, handle) = spawn_flaky_gateway(2).await;
        let client = ControlPlaneClient {
            base_url: Some(base_url),
            ..Default::default()
        };
        let err = client
            .send(Method::POST, "v1/orca/links", Some(json!({})), false)
            .await
            .err()
            .unwrap();
        handle.abort();
        assert_eq!(err, "Control plane request failed (502)");
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
