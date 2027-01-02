//! Control-plane HTTP & OAuth 2.0 client for `aixnn-cli`.
//!
//! Supports:
//! 1. OAuth 2.0 Authorization Code + PKCE S256 with a local loopback HTTP callback.
//! 2. OAuth 2.0 Device Authorization Flow (RFC 8628) for headless/SSH servers.
//! 3. Password / email-code / TOTP fallback authentication.
//! 4. Device registration, claiming, presence, endpoint publication, temporary access,
//!    and MagicDNS SSH token APIs.

use crate::cli::{
    debug_log,
    state::{default_hostname, SavedSession},
    CLI_CLIENT_ID, CLI_USER_AGENT,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use reqwest::{Client, Method, StatusCode, Url};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

#[derive(Clone)]
pub struct CliApiClient {
    http: Client,
    base_url: Url,
    access_token: Option<String>,
    /// 本机已注册认领的 CLI 设备安装身份 `(device_id, install_proof)`，用于同账号主设备审批与安装绑定校验。
    local_device: Option<(String, String)>,
}

#[derive(Debug, Deserialize)]
pub struct DeviceCodeStarted {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: i64,
    pub interval: u64,
}

#[derive(Debug, Deserialize)]
pub struct OAuthTokenResponse {
    pub token_type: String,
    pub access_token: String,
    pub account_id: String,
    pub email: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub expires_in: i64,
    pub scope: String,
}

#[derive(Debug)]
pub enum DevicePollOutcome {
    Pending,
    SlowDown(u64),
    Token(OAuthTokenResponse),
    Denied,
    Expired,
}

// Matches backend/src/main.rs::LoginResponse (`#[serde(tag = "status")]`) where MFA challenges
// return `{"status":"mfa_required","challenge_token":...}` without a boolean field.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum LoginOutcome {
    Authenticated {
        access_token: String,
        account_id: String,
        expires_at: DateTime<Utc>,
    },
    MfaRequired {
        #[serde(default)]
        status: Option<String>,
        challenge_token: String,
        expires_at: DateTime<Utc>,
    },
}

#[derive(Debug, Deserialize)]
pub struct AccountProfile {
    pub account_id: String,
    pub email: String,
    pub password_configured: bool,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct OwnedDevice {
    pub id: String,
    pub display_name: String,
    pub status: String,
    pub online: bool,
    pub form_factor: String,
    pub receiver_readiness: String,
    pub last_seen_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ManagedRelayAssignment {
    pub mode: String,
    pub relay_node_id: Option<String>,
    pub relay_candidate: Option<String>,
    pub relay_websocket_url: Option<String>,
    pub relay_registration: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct EndpointWire {
    pub direct_session_id: String,
    // `backend/src/main.rs::DeviceEndpointAdvertisement` (used by `/v1/temporary-access/connect`,
    // `/v1/devices/:id/connect`, and `/v1/mdns-ssh/connect`) serializes the grant ID as
    // `authorization_id`; keep `access_grant_id` as the primary field name for older callers/mocks.
    #[serde(alias = "authorization_id")]
    pub access_grant_id: String,
    #[serde(default)]
    pub candidate: Option<String>,
    #[serde(default)]
    pub candidates: Vec<String>,
    pub certificate_der_b64: String,
    pub certificate_fingerprint: String,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub relay_candidate: Option<String>,
    #[serde(default)]
    pub relay_route: Option<String>,
    #[serde(default)]
    pub relay_websocket_url: Option<String>,
    #[serde(default)]
    pub relay_registration: Option<String>,
    #[serde(default)]
    pub credential_kind: Option<String>,
    #[serde(default)]
    pub allowed_username: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SshTokenSummary {
    pub id: String,
    pub token_prefix: String,
    pub label: String,
    pub allowed_username: Option<String>,
    pub allow_native_ssh: bool,
    pub allow_web_ssh: bool,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccountSshTokenSummary {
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

#[derive(Clone, Debug, Deserialize)]
pub struct CreatedSshToken {
    pub token_info: SshTokenSummary,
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

impl CliApiClient {
    pub fn new(raw_base_url: &str, access_token: Option<String>) -> Result<Self, String> {
        let base_url = normalize_base_url(raw_base_url)?;
        let http = Client::builder()
            // 始终发送稳定的客户端 User-Agent，避免 Cloudflare WAF 1010 拦截并便于服务端识别版本。
            .user_agent(CLI_USER_AGENT)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| format!("Failed to initialize HTTP client: {e}"))?;
        Ok(Self {
            http,
            base_url,
            access_token,
            local_device: None,
        })
    }

    /// 绑定本机 CLI 安装身份，供主设备审批预检与 `/v1/temporary-access/connect` 附带安装证明请求头。
    pub fn with_device_identity(mut self, device_id: String, install_proof: String) -> Self {
        if !device_id.trim().is_empty() && !install_proof.trim().is_empty() {
            self.local_device = Some((device_id, install_proof));
        }
        self
    }

    /// Drop cached HTTP connections and resolve the current proxy again.
    pub(super) fn fresh_transport(&self) -> Result<Self, String> {
        let mut api = Self::new(self.base_url.as_str(), self.access_token.clone())?;
        api.local_device = self.local_device.clone();
        Ok(api)
    }

    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    pub fn set_access_token(&mut self, token: Option<String>) {
        self.access_token = token;
    }

    pub fn rendezvous_ws_url(&self) -> Result<String, String> {
        let mut ws = self
            .base_url
            .join("v1/rendezvous/ws")
            .map_err(|e| format!("Invalid rendezvous URL: {e}"))?;
        match self.base_url.scheme() {
            "https" => ws.set_scheme("wss").map_err(|_| "Invalid WS scheme")?,
            "http" => ws.set_scheme("ws").map_err(|_| "Invalid WS scheme")?,
            other => return Err(format!("Unsupported URL scheme: {other}")),
        }
        Ok(ws.to_string())
    }

    pub async fn oauth_start_device_flow(
        &self,
        client_name: Option<&str>,
        scope: &str,
    ) -> Result<DeviceCodeStarted, String> {
        let url = self.endpoint("v1/oauth/device/code")?;
        debug_log("http", &format!("--> POST {}", sanitize_url_for_log(&url)));
        let resp = self
            .http
            .post(url)
            .json(&json!({
                "client_id": CLI_CLIENT_ID,
                "scope": scope,
                "client_name": client_name,
            }))
            .send()
            .await
            .map_err(|e| format!("Failed to start OAuth device flow: {e}"))?;
        log_http_response("POST", &resp);
        if !resp.status().is_success() {
            return Err(read_error_body("POST", resp).await);
        }
        resp.json::<DeviceCodeStarted>()
            .await
            .map_err(|e| format!("Invalid OAuth device flow response: {e}"))
    }

    pub async fn oauth_poll_device_token(
        &self,
        device_code: &str,
    ) -> Result<DevicePollOutcome, String> {
        let url = self.endpoint("v1/oauth/token")?;
        debug_log("http", &format!("--> POST {}", sanitize_url_for_log(&url)));
        let resp = self
            .http
            .post(url)
            .json(&json!({
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "client_id": CLI_CLIENT_ID,
                "device_code": device_code,
            }))
            .send()
            .await
            .map_err(|e| format!("Failed to poll OAuth token: {e}"))?;
        log_http_response("POST", &resp);
        if resp.status().is_success() {
            let token = resp
                .json::<OAuthTokenResponse>()
                .await
                .map_err(|e| format!("Invalid OAuth token payload: {e}"))?;
            return Ok(DevicePollOutcome::Token(token));
        }
        #[derive(Deserialize)]
        struct OAuthErr {
            error: String,
            error_description: Option<String>,
            interval: Option<u64>,
        }
        let endpoint = sanitize_url_for_log(resp.url());
        let status = resp.status();
        let cf_ray = header_str(resp.headers(), "cf-ray");
        let header_rid = header_str(resp.headers(), "x-request-id");
        let body = resp.text().await.unwrap_or_default();
        let parsed: OAuthErr = serde_json::from_str(&body).map_err(|_| {
            format_http_error(
                "POST",
                &endpoint,
                status,
                None,
                header_rid.as_deref(),
                cf_ray.as_deref(),
                &body,
            )
        })?;
        match parsed.error.as_str() {
            "authorization_pending" => Ok(DevicePollOutcome::Pending),
            "slow_down" => Ok(DevicePollOutcome::SlowDown(parsed.interval.unwrap_or(8))),
            "access_denied" => Ok(DevicePollOutcome::Denied),
            "expired_token" => Ok(DevicePollOutcome::Expired),
            other => Err(format!(
                "OAuth error ({other}): {}",
                parsed.error_description.unwrap_or_default()
            )),
        }
    }

    pub async fn oauth_exchange_pkce_code(
        &self,
        code: &str,
        redirect_uri: &str,
        code_verifier: &str,
    ) -> Result<OAuthTokenResponse, String> {
        let url = self.endpoint("v1/oauth/token")?;
        debug_log("http", &format!("--> POST {}", sanitize_url_for_log(&url)));
        let resp = self
            .http
            .post(url)
            .json(&json!({
                "grant_type": "authorization_code",
                "client_id": CLI_CLIENT_ID,
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": code_verifier,
            }))
            .send()
            .await
            .map_err(|e| format!("Failed to exchange PKCE code: {e}"))?;
        log_http_response("POST", &resp);
        if !resp.status().is_success() {
            return Err(read_error_body("POST", resp).await);
        }
        resp.json::<OAuthTokenResponse>()
            .await
            .map_err(|e| format!("Invalid OAuth token response: {e}"))
    }

    pub async fn login_password(
        &self,
        email: &str,
        password: &str,
    ) -> Result<LoginOutcome, String> {
        let url = self.endpoint("v1/auth/login")?;
        debug_log("http", &format!("--> POST {}", sanitize_url_for_log(&url)));
        let resp = self
            .http
            .post(url)
            .json(&json!({ "email": email, "password": password }))
            .send()
            .await
            .map_err(|e| format!("Login request failed: {e}"))?;
        log_http_response("POST", &resp);
        if !resp.status().is_success() {
            return Err(read_error_body("POST", resp).await);
        }
        resp.json::<LoginOutcome>()
            .await
            .map_err(|e| format!("Invalid login response: {e}"))
    }

    pub async fn verify_mfa(
        &self,
        challenge_token: &str,
        code: &str,
    ) -> Result<LoginOutcome, String> {
        let url = self.endpoint("v1/auth/mfa/challenge/verify")?;
        debug_log("http", &format!("--> POST {}", sanitize_url_for_log(&url)));
        let resp = self
            .http
            .post(url)
            .json(&json!({ "challenge_token": challenge_token, "code": code }))
            .send()
            .await
            .map_err(|e| format!("MFA request failed: {e}"))?;
        log_http_response("POST", &resp);
        if !resp.status().is_success() {
            return Err(read_error_body("POST", resp).await);
        }
        resp.json::<LoginOutcome>()
            .await
            .map_err(|e| format!("Invalid MFA response: {e}"))
    }

    pub async fn account_profile(&self) -> Result<AccountProfile, String> {
        self.authed_json(Method::GET, "v1/auth/me", None).await
    }

    pub async fn logout(&self) -> Result<(), String> {
        self.authed_empty(Method::POST, "v1/auth/logout", None)
            .await
    }

    pub async fn register_device(
        &self,
        device_id: &str,
        install_proof: &str,
        display_name: &str,
    ) -> Result<(), String> {
        let url = self.endpoint("v1/devices/register")?;
        debug_log("http", &format!("--> POST {}", sanitize_url_for_log(&url)));
        let resp = self
            .http
            .post(url)
            .json(&json!({
                "device_id": device_id,
                "install_proof": install_proof,
                "display_name": display_name,
                // Identify CLI/windowless hosts so desktop clients hide GUI remote-control tools.
                "form_factor": "headless_cli",
                "platform": std::env::consts::OS,
            }))
            .send()
            .await
            .map_err(|e| format!("Device registration failed: {e}"))?;
        log_http_response("POST", &resp);
        if resp.status().is_success() || resp.status() == StatusCode::CONFLICT {
            return Ok(());
        }
        Err(read_error_body("POST", resp).await)
    }

    pub async fn claim_device(&self, device_id: &str, install_proof: &str) -> Result<(), String> {
        let url = self.endpoint(&format!("v1/devices/{device_id}/claim"))?;
        debug_log("http", &format!("--> POST {}", sanitize_url_for_log(&url)));
        let token = self.bearer()?;
        let resp = self
            .http
            .post(url)
            .bearer_auth(token)
            .json(&json!({
                "local_confirmation": true,
                "install_proof": install_proof,
            }))
            .send()
            .await
            .map_err(|e| format!("Device claim failed: {e}"))?;
        log_http_response("POST", &resp);
        if resp.status().is_success() {
            return Ok(());
        }
        if resp.status() == StatusCode::CONFLICT {
            // Confirm this device actually belongs to the signed-in account rather than another user.
            if self
                .owned_devices()
                .await
                .is_ok_and(|list| list.iter().any(|d| d.id == device_id))
            {
                return Ok(());
            }
            return Err("Device ID is already claimed by a different account".into());
        }
        Err(read_error_body("POST", resp).await)
    }

    pub async fn update_presence(
        &self,
        device_id: &str,
        install_proof: &str,
        online: bool,
    ) -> Result<(), String> {
        let url = self.endpoint(&format!("v1/devices/{device_id}/presence"))?;
        debug_log("http", &format!("--> POST {}", sanitize_url_for_log(&url)));
        let resp = self
            .http
            .post(url)
            .bearer_auth(install_proof)
            .json(&json!({ "online": online, "platform": std::env::consts::OS }))
            .send()
            .await
            .map_err(|e| format!("Presence update failed: {e}"))?;
        log_http_response("POST", &resp);
        if !resp.status().is_success() {
            return Err(read_error_body("POST", resp).await);
        }
        Ok(())
    }

    pub async fn assign_device_relay(
        &self,
        device_id: &str,
        install_proof: &str,
        route: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<Option<ManagedRelayAssignment>, String> {
        let url = self.endpoint(&format!("v1/devices/{device_id}/relay-assignment"))?;
        debug_log("http", &format!("--> POST {}", sanitize_url_for_log(&url)));
        let resp = self
            .http
            .post(url)
            .bearer_auth(install_proof)
            .json(&json!({ "relay_route": route, "expires_at": expires_at }))
            .send()
            .await
            .map_err(|e| format!("Relay assignment failed: {e}"))?;
        log_http_response("POST", &resp);
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(read_error_body("POST", resp).await);
        }
        let wire = resp
            .json::<ManagedRelayAssignment>()
            .await
            .map_err(|e| format!("Invalid relay assignment response: {e}"))?;
        if wire.mode != "managed" {
            return Ok(None);
        }
        Ok(Some(wire))
    }

    pub async fn publish_direct_endpoint(
        &self,
        device_id: &str,
        install_proof: &str,
        candidates: &[String],
        certificate_der_b64: &str,
        certificate_fingerprint: &str,
        expires_at: DateTime<Utc>,
        relay_node_id: Option<&str>,
        relay_candidate: Option<&str>,
        relay_route: Option<&str>,
    ) -> Result<Option<String>, String> {
        #[derive(Deserialize)]
        struct Wire {
            relay_registration: Option<String>,
        }
        let url = self.endpoint(&format!("v1/devices/{device_id}/endpoint"))?;
        debug_log("http", &format!("--> POST {}", sanitize_url_for_log(&url)));
        let resp = self
            .http
            .post(url)
            .bearer_auth(install_proof)
            .json(&json!({
                "candidates": candidates,
                "certificate_der_b64": certificate_der_b64,
                "certificate_fingerprint": certificate_fingerprint,
                "expires_at": expires_at,
                "relay_node_id": relay_node_id,
                "relay_candidate": relay_candidate,
                "relay_route": relay_route,
                "allow_public_candidates": false,
            }))
            .send()
            .await
            .map_err(|e| format!("Publish endpoint failed: {e}"))?;
        log_http_response("POST", &resp);
        if !resp.status().is_success() {
            return Err(read_error_body("POST", resp).await);
        }
        let wire = resp
            .json::<Wire>()
            .await
            .map_err(|e| format!("Invalid publish endpoint response: {e}"))?;
        Ok(wire.relay_registration)
    }

    pub async fn unpublish_direct_endpoint(
        &self,
        device_id: &str,
        install_proof: &str,
    ) -> Result<(), String> {
        let url = self.endpoint(&format!("v1/devices/{device_id}/endpoint"))?;
        debug_log("http", &format!("--> DELETE {}", sanitize_url_for_log(&url)));
        let resp = self
            .http
            .delete(url)
            .bearer_auth(install_proof)
            .send()
            .await
            .map_err(|e| format!("Unpublish endpoint failed: {e}"))?;
        log_http_response("DELETE", &resp);
        if !resp.status().is_success() && resp.status() != StatusCode::NOT_FOUND {
            return Err(read_error_body("DELETE", resp).await);
        }
        Ok(())
    }

    pub async fn owned_devices(&self) -> Result<Vec<OwnedDevice>, String> {
        self.authed_json(Method::GET, "v1/devices/mine", None).await
    }

    pub async fn create_device_invitation(&self, device_id: &str) -> Result<String, String> {
        #[derive(Deserialize)]
        struct Wire {
            credential: String,
        }
        let wire: Wire = self
            .authed_json(
                Method::POST,
                "v1/device-invitations",
                Some(json!({ "device_id": device_id })),
            )
            .await?;
        Ok(wire.credential)
    }

    pub async fn connect_temporary_access(
        &self,
        device_id: &str,
        credential: &str,
        credential_kind: &str,
        requested_tool: &str,
        nonce: &str,
    ) -> Result<EndpointWire, String> {
        self.connect_temporary_access_with_policy(
            device_id,
            credential,
            credential_kind,
            requested_tool,
            nonce,
            false,
        )
        .await
    }

    /// 发起临时/直连端点协商：设置 75s 超时匹配服务端 60s 确认窗口，并在已绑定本机 CLI 安装身份时附带安装证明头。
    pub async fn connect_temporary_access_with_policy(
        &self,
        device_id: &str,
        credential: &str,
        credential_kind: &str,
        requested_tool: &str,
        nonce: &str,
        require_same_account: bool,
    ) -> Result<EndpointWire, String> {
        let token = self.bearer()?;
        let url = self.endpoint("v1/temporary-access/connect")?;
        debug_log("http", &format!("--> POST {}", sanitize_url_for_log(&url)));
        let mut req = self
            .http
            .request(Method::POST, url)
            .bearer_auth(token)
            .timeout(Duration::from_secs(75))
            .json(&json!({
                "device_id": device_id,
                "credential": credential,
                "capability": "device.connect",
                "nonce": nonce,
                "credential_kind": credential_kind,
                "requested_tool": requested_tool,
                "require_same_account": require_same_account,
                "supports_finite_session_expiry": true,
            }));
        if let Some((local_id, install_proof)) = &self.local_device {
            req = req
                .header("x-aixnn-device-id", local_id)
                .header("x-aixnn-install-proof", install_proof);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| request_failure("v1/temporary-access/connect", &e))?;
        log_http_response("POST", &resp);
        if !resp.status().is_success() {
            return Err(read_error_body("POST", resp).await);
        }
        resp.json::<EndpointWire>()
            .await
            .map_err(|e| format!("Invalid JSON response from v1/temporary-access/connect: {e}"))
    }

    /// 为同账号免密连接执行主设备审批预检与轮询等待（最长 10 分钟），优先走轻量状态端点并在旧控制面回退全量状态端点。
    pub async fn check_primary_approval(
        &self,
        target_device_id: &str,
        capability: &str,
        requested_tool: Option<&str>,
        on_pending: impl FnOnce(),
    ) -> Result<(), String> {
        self.check_primary_approval_with_timing(
            target_device_id,
            capability,
            requested_tool,
            Duration::from_secs(600),
            Duration::from_secs(2),
            on_pending,
        )
        .await
    }

    async fn check_primary_approval_with_timing(
        &self,
        target_device_id: &str,
        capability: &str,
        requested_tool: Option<&str>,
        timeout: Duration,
        base_interval: Duration,
        on_pending: impl FnOnce(),
    ) -> Result<(), String> {
        let Some((local_id, install_proof)) = self.local_device.as_ref() else {
            return Err(
                "Same-account primary device approval requires an enrolled local CLI device. Run `aixnn-cli install` (or `aixnn-cli login`) first, or pass `--credential <code|password>`.".into()
            );
        };
        let token = self.bearer()?;
        let preflight_url = self.endpoint("v1/device-control/requests")?;
        let resp = self
            .http
            .request(Method::POST, preflight_url)
            .bearer_auth(token)
            .json(&json!({
                "device_id": local_id,
                "install_proof": install_proof,
                "target_device_id": target_device_id,
                "capability": capability,
                "requested_tool": requested_tool,
            }))
            .send()
            .await
            .map_err(|e| request_failure("v1/device-control/requests", &e))?;
        if resp.status() == StatusCode::NO_CONTENT {
            return Ok(());
        }
        let status_code = resp.status();
        let body = resp.text().await.unwrap_or_default();
        let err_code = serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned));
        if status_code == StatusCode::CONFLICT
            && err_code.as_deref() == Some("primary_approval_pending")
        {
            on_pending();
            return self
                .poll_primary_approval_cli(
                    local_id,
                    install_proof,
                    target_device_id,
                    capability,
                    requested_tool,
                    timeout,
                    base_interval,
                )
                .await;
        }
        Err(format!(
            "Primary device approval failed (HTTP {}): {}",
            status_code.as_u16(),
            err_code.unwrap_or(body)
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn poll_primary_approval_cli(
        &self,
        local_id: &str,
        install_proof: &str,
        target_device_id: &str,
        capability: &str,
        requested_tool: Option<&str>,
        timeout: Duration,
        base_interval: Duration,
    ) -> Result<(), String> {
        #[derive(Deserialize)]
        struct LightStatus {
            request_id: Option<String>,
            state: String,
        }
        #[derive(Deserialize)]
        struct FullStatus {
            requests: Vec<FullRequest>,
        }
        #[derive(Deserialize)]
        struct FullRequest {
            id: String,
            source_device_id: String,
            target_device_id: String,
            state: String,
            #[serde(default)]
            one_time: bool,
            scope: FullScope,
        }
        #[derive(Deserialize)]
        struct FullScope {
            capability: String,
            requested_tool: Option<String>,
        }

        let norm_cap = capability.trim().to_ascii_lowercase();
        let norm_tool = requested_tool.map(|value| {
            match value.trim().to_ascii_lowercase().as_str() {
                "ai" | "ai_share" => "ai_share".to_owned(),
                "control_mcp" | "aix_control" => "aix_control".to_owned(),
                "voice" | "microphone" => "microphone".to_owned(),
                other => other.to_owned(),
            }
        });
        let token = self.bearer()?.to_owned();
        let mut pinned_id: Option<String> = None;
        let mut use_lightweight = true;
        let mut error_backoff = base_interval;
        let max_backoff = (base_interval * 5).max(Duration::from_millis(50));

        tokio::time::timeout(timeout, async {
            loop {
                let outcome: Result<Result<bool, String>, String> = if use_lightweight {
                    let url = self.endpoint("v1/device-control/requests/status")?;
                    match self
                        .http
                        .request(Method::POST, url)
                        .bearer_auth(&token)
                        .json(&json!({
                            "device_id": local_id,
                            "install_proof": install_proof,
                            "target_device_id": target_device_id,
                            "capability": capability,
                            "requested_tool": requested_tool,
                            "request_id": pinned_id,
                        }))
                        .send()
                        .await
                    {
                        Ok(resp) if resp.status().is_success() => {
                            let wire = resp
                                .json::<LightStatus>()
                                .await
                                .map_err(|e| format!("Invalid approval status JSON: {e}"))?;
                            if let (Some(pinned), Some(returned)) =
                                (pinned_id.as_deref(), wire.request_id.as_deref())
                            {
                                if pinned != returned {
                                    return Err(
                                        "The primary device approval request expired or was withdrawn."
                                            .into(),
                                    );
                                }
                            }
                            Ok(match wire.state.as_str() {
                                "pending" => {
                                    if let Some(id) = wire.request_id {
                                        pinned_id.get_or_insert(id);
                                    }
                                    Ok(false)
                                }
                                "approved" => Ok(true),
                                "denied" => Err(
                                    "Your primary device declined this connection. Try again after the decision expires."
                                        .into(),
                                ),
                                _ => Err(
                                    "The primary device approval request expired or was withdrawn."
                                        .into(),
                                ),
                            })
                        }
                        Ok(resp)
                            if resp.status() == StatusCode::NOT_FOUND
                                || resp.status() == StatusCode::METHOD_NOT_ALLOWED =>
                        {
                            use_lightweight = false;
                            continue;
                        }
                        Ok(resp)
                            if resp.status().is_server_error()
                                || resp.status() == StatusCode::TOO_MANY_REQUESTS =>
                        {
                            Err(format!("transient HTTP {}", resp.status().as_u16()))
                        }
                        Ok(resp) => {
                            return Err(read_error_body("POST", resp).await);
                        }
                        Err(e) => Err(format!("transient network error: {e}")),
                    }
                } else {
                    let url = self.endpoint("v1/me/primary-device/status")?;
                    match self
                        .http
                        .request(Method::POST, url)
                        .bearer_auth(&token)
                        .json(&json!({
                            "pending_only": false,
                            "device_id": local_id,
                            "install_proof": install_proof,
                        }))
                        .send()
                        .await
                    {
                        Ok(resp) if resp.status().is_success() => {
                            let wire = resp
                                .json::<FullStatus>()
                                .await
                                .map_err(|e| format!("Invalid primary status JSON: {e}"))?;
                            let matched = wire.requests.iter().find(|r| {
                                !r.one_time
                                    && r.source_device_id == local_id
                                    && r.target_device_id == target_device_id
                                    && r.scope.capability.trim().eq_ignore_ascii_case(&norm_cap)
                                    && r.scope
                                        .requested_tool
                                        .as_deref()
                                        .map(|v| v.trim().to_ascii_lowercase())
                                        == norm_tool
                                    && pinned_id.as_ref().is_none_or(|id| id == &r.id)
                            });
                            Ok(match matched {
                                Some(row) if row.state == "pending" => {
                                    pinned_id.get_or_insert_with(|| row.id.clone());
                                    Ok(false)
                                }
                                Some(row) if row.state == "approved" => Ok(true),
                                Some(row) if row.state == "denied" => Err(
                                    "Your primary device declined this connection. Try again after the decision expires."
                                        .into(),
                                ),
                                _ => Err(
                                    "The primary device approval request expired or was withdrawn."
                                        .into(),
                                ),
                            })
                        }
                        Ok(resp)
                            if resp.status().is_server_error()
                                || resp.status() == StatusCode::TOO_MANY_REQUESTS =>
                        {
                            Err(format!("transient HTTP {}", resp.status().as_u16()))
                        }
                        Ok(resp) => return Err(read_error_body("POST", resp).await),
                        Err(e) => Err(format!("transient network error: {e}")),
                    }
                };

                match outcome {
                    Ok(Ok(true)) => return Ok(()),
                    Ok(Ok(false)) => {
                        error_backoff = base_interval;
                        tokio::time::sleep(base_interval).await;
                    }
                    Ok(Err(fatal)) => return Err(fatal),
                    Err(_transient) => {
                        tokio::time::sleep(error_backoff).await;
                        error_backoff = (error_backoff * 2).min(max_backoff);
                    }
                }
            }
        })
        .await
        .map_err(|_| "The primary device approval request expired or was withdrawn.".to_owned())?
    }

    /// 统一 CLI 临时连接授权入口：有显式凭据直连；否则若目标属同账号设备则自动执行主设备审批并走同账号邀请。
    pub async fn authorize_temporary_connection(
        &self,
        device_id: &str,
        explicit_credential: Option<(&str, &str)>,
        requested_tool: &str,
        nonce: &str,
        on_pending: impl FnOnce(),
    ) -> Result<(EndpointWire, String), String> {
        if let Some((cred, kind)) = explicit_credential {
            let wire = self
                .connect_temporary_access_with_policy(
                    device_id,
                    cred,
                    kind,
                    requested_tool,
                    nonce,
                    false,
                )
                .await?;
            return Ok((wire, cred.to_owned()));
        }
        let same_account = self
            .owned_devices()
            .await
            .map(|devices| devices.iter().any(|d| d.id == device_id))
            .unwrap_or(false);
        if same_account {
            self.check_primary_approval(
                device_id,
                "device.connect",
                Some(requested_tool),
                on_pending,
            )
            .await?;
        }
        let credential = self.create_device_invitation(device_id).await?;
        let wire = self
            .connect_temporary_access_with_policy(
                device_id,
                &credential,
                "invitation",
                requested_tool,
                nonce,
                same_account,
            )
            .await?;
        Ok((wire, credential))
    }

    pub async fn disconnect_temporary_access(
        &self,
        device_id: &str,
        direct_session_id: &str,
        nonce: &str,
        credential: &str,
    ) -> Result<(), String> {
        self.authed_empty(
            Method::POST,
            "v1/temporary-access/disconnect",
            Some(json!({
                "device_id": device_id,
                "direct_session_id": direct_session_id,
                "credential": credential,
                "capability": "device.connect",
                "nonce": nonce,
            })),
        )
        .await
    }

    pub async fn connect_mdns_ssh(
        &self,
        ssh_token: &str,
        nonce: &str,
    ) -> Result<(String, EndpointWire), String> {
        #[derive(Deserialize)]
        struct Wire {
            device_id: String,
            #[serde(default)]
            allowed_username: Option<String>,
            endpoint: EndpointWire,
        }
        let url = self.endpoint("v1/mdns-ssh/connect")?;
        debug_log("http", &format!("--> POST {}", sanitize_url_for_log(&url)));
        let mut req = self.http.post(url).json(&json!({
            "token": ssh_token,
            "nonce": nonce,
        }));
        if let Some(token) = &self.access_token {
            req = req.bearer_auth(token);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("MagicDNS SSH connect failed: {e}"))?;
        log_http_response("POST", &resp);
        if !resp.status().is_success() {
            return Err(read_error_body("POST", resp).await);
        }
        let mut wire: Wire = resp
            .json()
            .await
            .map_err(|e| format!("Invalid MagicDNS SSH response: {e}"))?;
        wire.endpoint.credential_kind = Some("mdns_ssh_token".into());
        wire.endpoint.allowed_username = wire.allowed_username;
        Ok((wire.device_id, wire.endpoint))
    }

    pub async fn disconnect_mdns_ssh(
        &self,
        ssh_token: &str,
        device_id: &str,
        direct_session_id: &str,
        nonce: &str,
    ) -> Result<(), String> {
        let url = self.endpoint("v1/mdns-ssh/disconnect")?;
        let _ = self
            .http
            .post(url)
            .json(&json!({
                "token": ssh_token,
                "device_id": device_id,
                "direct_session_id": direct_session_id,
                "nonce": nonce,
            }))
            .send()
            .await;
        Ok(())
    }

    pub async fn create_ssh_token(
        &self,
        device_id: &str,
        label: &str,
        allowed_username: Option<&str>,
        ttl_hours: Option<i64>,
        allow_native_ssh: bool,
        allow_web_ssh: bool,
    ) -> Result<CreatedSshToken, String> {
        self.authed_json(
            Method::POST,
            &format!("v1/devices/{device_id}/ssh-tokens"),
            Some(json!({
                "label": label,
                "allowed_username": allowed_username,
                "expires_in_seconds": ttl_hours.unwrap_or(0).saturating_mul(3600),
                "never_expires": ttl_hours.is_none(),
                "allow_native_ssh": allow_native_ssh,
                "allow_web_ssh": allow_web_ssh,
            })),
        )
        .await
    }

    pub async fn list_ssh_tokens(&self, device_id: &str) -> Result<Vec<SshTokenSummary>, String> {
        self.authed_json(
            Method::GET,
            &format!("v1/devices/{device_id}/ssh-tokens"),
            None,
        )
        .await
    }

    pub async fn list_account_ssh_tokens(&self) -> Result<Vec<AccountSshTokenSummary>, String> {
        self.authed_json(Method::GET, "v1/ssh-tokens", None).await
    }

    pub async fn revoke_ssh_token(&self, device_id: &str, token_id: &str) -> Result<(), String> {
        self.authed_empty(
            Method::POST,
            &format!("v1/devices/{device_id}/ssh-tokens/{token_id}/revoke"),
            Some(json!({})),
        )
        .await
    }

    fn bearer(&self) -> Result<&str, String> {
        self.access_token
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Not logged in; run `aixnn-cli login` first".to_owned())
    }

    fn endpoint(&self, path: &str) -> Result<Url, String> {
        self.base_url
            .join(path)
            .map_err(|e| format!("Invalid API path {path}: {e}"))
    }

    pub(super) async fn authed_json<T: for<'de> Deserialize<'de>>(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<T, String> {
        let token = self.bearer()?;
        let url = self.endpoint(path)?;
        let method_str = method.as_str().to_owned();
        debug_log(
            "http",
            &format!("--> {method_str} {}", sanitize_url_for_log(&url)),
        );
        let mut req = self.http.request(method, url).bearer_auth(token);
        if let Some(payload) = body {
            req = req.json(&payload);
        }
        let resp = req.send().await.map_err(|e| request_failure(path, &e))?;
        log_http_response(&method_str, &resp);
        if !resp.status().is_success() {
            return Err(read_error_body(&method_str, resp).await);
        }
        resp.json::<T>()
            .await
            .map_err(|e| format!("Invalid JSON response from {path}: {e}"))
    }

    async fn authed_empty(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<(), String> {
        let token = self.bearer()?;
        let url = self.endpoint(path)?;
        let method_str = method.as_str().to_owned();
        debug_log(
            "http",
            &format!("--> {method_str} {}", sanitize_url_for_log(&url)),
        );
        let mut req = self.http.request(method, url).bearer_auth(token);
        if let Some(payload) = body {
            req = req.json(&payload);
        }
        let resp = req.send().await.map_err(|e| request_failure(path, &e))?;
        log_http_response(&method_str, &resp);
        if !resp.status().is_success() {
            return Err(read_error_body(&method_str, resp).await);
        }
        Ok(())
    }
}

/// Executes an OAuth 2.0 PKCE S256 login flow with a one-shot loopback HTTP callback.
pub async fn run_pkce_oauth_login(
    api: &CliApiClient,
    scope: &str,
    open_browser: bool,
) -> Result<SavedSession, String> {
    let (code_verifier, code_challenge) = generate_pkce_pair()?;
    let state = random_url_safe(24)?;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("Failed to bind local OAuth callback listener: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("Failed to read callback port: {e}"))?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");

    let mut auth_url = api
        .base_url()
        .join("cli-auth/")
        .map_err(|e| format!("Invalid auth URL: {e}"))?;
    auth_url
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", CLI_CLIENT_ID)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("code_challenge", &code_challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("scope", scope)
        .append_pair("state", &state);

    println!("Open the following URL in your browser to authorize aixnn-cli:");
    println!("  {auth_url}");
    if open_browser {
        let _ = try_open_browser(auth_url.as_str());
    }
    println!("Waiting for browser authorization callback on {redirect_uri} ...");

    let code = tokio::time::timeout(
        Duration::from_secs(300),
        await_loopback_callback(listener, &state),
    )
    .await
    .map_err(|_| "Timed out waiting for OAuth browser callback (300s)".to_owned())??;

    let token = api
        .oauth_exchange_pkce_code(&code, &redirect_uri, &code_verifier)
        .await?;
    Ok(SavedSession {
        base_url: api.base_url().to_string(),
        access_token: token.access_token,
        account_id: token.account_id,
        email: token.email,
        scope: Some(token.scope),
        expires_at: token.expires_at,
    })
}

/// Executes an RFC 8628 OAuth 2.0 Device Authorization Flow login (ideal for headless/SSH servers).
pub async fn run_device_oauth_login(
    api: &CliApiClient,
    scope: &str,
    open_browser: bool,
) -> Result<SavedSession, String> {
    let client_name = default_hostname();
    let started = api
        .oauth_start_device_flow(Some(&client_name), scope)
        .await?;

    println!("To authorize this server ({client_name}), open:");
    println!("  {}", started.verification_uri);
    println!("And enter user code: {}", started.user_code);
    println!("Or open direct link: {}", started.verification_uri_complete);
    if open_browser {
        try_open_browser(&started.verification_uri_complete);
    }

    poll_device_flow_until_done(api, &started).await
}

async fn poll_device_flow_until_done(
    api: &CliApiClient,
    started: &DeviceCodeStarted,
) -> Result<SavedSession, String> {
    let deadline =
        tokio::time::Instant::now() + Duration::from_secs(started.expires_in.max(60) as u64);
    let mut interval = Duration::from_secs(started.interval.max(2));
    let mut consecutive_network_errors = 0u32;

    loop {
        tokio::time::sleep(interval).await;
        if tokio::time::Instant::now() >= deadline {
            return Err("OAuth device code expired before approval".into());
        }
        match api.oauth_poll_device_token(&started.device_code).await {
            Ok(outcome) => {
                consecutive_network_errors = 0;
                match outcome {
                    DevicePollOutcome::Pending => continue,
                    DevicePollOutcome::SlowDown(next_secs) => {
                        interval = Duration::from_secs(next_secs.max(3));
                    }
                    DevicePollOutcome::Denied => {
                        return Err("OAuth authorization was denied by user".into());
                    }
                    DevicePollOutcome::Expired => {
                        return Err("OAuth device code expired".into());
                    }
                    DevicePollOutcome::Token(token) => {
                        return Ok(SavedSession {
                            base_url: api.base_url().to_string(),
                            access_token: token.access_token,
                            account_id: token.account_id,
                            email: token.email,
                            scope: Some(token.scope),
                            expires_at: token.expires_at,
                        });
                    }
                }
            }
            Err(err)
                if consecutive_network_errors < 5
                    && err.starts_with("Failed to poll OAuth token:") =>
            {
                consecutive_network_errors += 1;
                eprintln!("Temporary network error polling OAuth token ({consecutive_network_errors}/5); retrying...");
                continue;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Runs OAuth 2.0 PKCE loopback and RFC 8628 Device Flow concurrently so both local browser
/// callbacks and remote headless/sandbox approvals work seamlessly with zero required flags.
pub async fn run_auto_oauth_login(
    api: &CliApiClient,
    scope: &str,
    try_browser: bool,
) -> Result<SavedSession, String> {
    run_auto_oauth_login_with_hook(api, scope, try_browser, None).await
}

async fn run_auto_oauth_login_with_hook(
    api: &CliApiClient,
    scope: &str,
    try_browser: bool,
    on_pkce_ready: Option<tokio::sync::oneshot::Sender<(u16, String)>>,
) -> Result<SavedSession, String> {
    let client_name = default_hostname();
    let started = api
        .oauth_start_device_flow(Some(&client_name), scope)
        .await?;

    // Best-effort local PKCE loopback listener: if binding fails on a locked-down sandbox,
    // keep going transparently with RFC 8628 Device Flow alone.
    let pkce_ctx = match TcpListener::bind("127.0.0.1:0").await {
        Ok(listener) => match listener.local_addr() {
            Ok(addr) => {
                let (code_verifier, code_challenge) = generate_pkce_pair()?;
                let state = random_url_safe(24)?;
                let redirect_uri = format!("http://127.0.0.1:{}/callback", addr.port());
                let mut auth_url = api
                    .base_url()
                    .join("cli-auth/")
                    .map_err(|e| format!("Invalid auth URL: {e}"))?;
                auth_url
                    .query_pairs_mut()
                    .append_pair("response_type", "code")
                    .append_pair("client_id", CLI_CLIENT_ID)
                    .append_pair("redirect_uri", &redirect_uri)
                    .append_pair("code_challenge", &code_challenge)
                    .append_pair("code_challenge_method", "S256")
                    .append_pair("scope", scope)
                    .append_pair("state", &state);
                if let Some(tx) = on_pkce_ready {
                    let _ = tx.send((addr.port(), state.clone()));
                }
                Some((listener, redirect_uri, code_verifier, state, auth_url))
            }
            Err(_) => None,
        },
        Err(_) => None,
    };

    let dashboard_url = format!(
        "{}/dashboard/",
        api.base_url().as_str().trim_end_matches('/')
    );
    println!("Authorize {client_name}:");
    println!("  Device link: {}", started.verification_uri_complete);
    println!(
        "  User code:   {}  (or approve at {dashboard_url})",
        started.user_code
    );
    if let Some((_, ref redirect_uri, _, _, ref auth_url)) = pkce_ctx {
        println!("  Local link:  {auth_url}");
        println!(
            "Listening for both browser callback ({redirect_uri}) and device code approval..."
        );
    } else {
        println!("Listening for device code approval...");
    }

    if try_browser {
        // Attempt platform browser launch non-fatally even without --no-browser; headless hosts
        // with no GUI simply ignore the detached launcher while Device Flow continues polling.
        let browser_target = pkce_ctx
            .as_ref()
            .map(|(_, _, _, _, url)| url.as_str())
            .unwrap_or(started.verification_uri_complete.as_str());
        try_open_browser(browser_target);
    }

    let mut pkce_done = pkce_ctx.is_none();
    let mut device_done = false;

    let pkce_fut = async {
        match pkce_ctx {
            Some((listener, redirect_uri, code_verifier, state, _)) => {
                let code = tokio::time::timeout(
                    Duration::from_secs(300),
                    await_loopback_callback(listener, &state),
                )
                .await
                .map_err(|_| "Timed out waiting for OAuth browser callback (300s)".to_owned())??;
                let token = api
                    .oauth_exchange_pkce_code(&code, &redirect_uri, &code_verifier)
                    .await?;
                Ok(SavedSession {
                    base_url: api.base_url().to_string(),
                    access_token: token.access_token,
                    account_id: token.account_id,
                    email: token.email,
                    scope: Some(token.scope),
                    expires_at: token.expires_at,
                })
            }
            None => Err("Loopback OAuth listener unavailable".to_owned()),
        }
    };
    tokio::pin!(pkce_fut);

    let device_fut = poll_device_flow_until_done(api, &started);
    tokio::pin!(device_fut);

    loop {
        tokio::select! {
            res = &mut pkce_fut, if !pkce_done => {
                pkce_done = true;
                match res {
                    Ok(session) => return Ok(session),
                    Err(err) => {
                        if err.contains("Authorization denied") || err.contains("access_denied") {
                            return Err(err);
                        }
                        if device_done {
                            return Err(err);
                        }
                        // PKCE listener failed or timed out without browser interaction; keep polling
                        // Device Flow rather than aborting a valid headless approval flow.
                    }
                }
            }
            res = &mut device_fut, if !device_done => {
                device_done = true;
                match res {
                    Ok(session) => return Ok(session),
                    Err(err) => {
                        if pkce_done || err.contains("denied") || err.contains("expired") {
                            return Err(err);
                        }
                    }
                }
            }
        }
    }
}

/// Heuristic: use Device Flow when inside an SSH session or on Linux without a GUI display.
pub fn should_prefer_device_flow() -> bool {
    if std::env::var_os("SSH_CONNECTION").is_some() || std::env::var_os("SSH_TTY").is_some() {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
            return true;
        }
    }
    false
}

pub fn generate_pkce_pair() -> Result<(String, String), String> {
    let verifier = random_url_safe(32)?;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    Ok((verifier, challenge))
}

fn random_url_safe(bytes_len: usize) -> Result<String, String> {
    let mut bytes = vec![0u8; bytes_len];
    getrandom::fill(&mut bytes).map_err(|_| "OS entropy unavailable")?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

async fn read_http_request_head(stream: &mut tokio::net::TcpStream) -> Option<String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let Ok(Ok(n)) = tokio::time::timeout(remaining, stream.read(&mut chunk)).await else {
            return None;
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= 8192 {
            break;
        }
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

async fn await_loopback_callback(
    listener: TcpListener,
    expected_state: &str,
) -> Result<String, String> {
    loop {
        let (mut stream, _) = listener
            .accept()
            .await
            .map_err(|e| format!("Callback accept failed: {e}"))?;
        // Guard against speculative browser preconnects or stalled sockets hanging the loop.
        let Some(request) = read_http_request_head(&mut stream).await else {
            continue;
        };
        let Some(first_line) = request.lines().next() else {
            continue;
        };
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");
        if method != "GET" || !target.starts_with("/callback") {
            let _ = stream
                .write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 9\r\n\r\nNot Found")
                .await;
            continue;
        }
        let Ok(parsed) = Url::parse(&format!("http://127.0.0.1{target}")) else {
            let _ = write_callback_html(&mut stream, false, "Malformed OAuth callback query").await;
            continue;
        };
        let mut code = None;
        let mut state = None;
        let mut error = None;
        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "code" => code = Some(v.into_owned()),
                "state" => state = Some(v.into_owned()),
                "error" => error = Some(v.into_owned()),
                _ => {}
            }
        }
        if let Some(err) = error {
            let _ = write_callback_html(&mut stream, false, "Authorization denied").await;
            return Err(format!("OAuth callback returned error: {err}"));
        }
        if state.as_deref() != Some(expected_state) {
            // Do not abort on stale browser tabs; reject with 400 and keep waiting for the live request.
            let _ = write_callback_html(&mut stream, false, "Invalid state parameter").await;
            continue;
        }
        let Some(code) = code.filter(|s| !s.is_empty()) else {
            let _ = write_callback_html(&mut stream, false, "Missing authorization code").await;
            continue;
        };
        let _ = write_callback_html(
            &mut stream,
            true,
            "AIXNN CLI authorized. You may close this browser tab and return to the terminal.",
        )
        .await;
        return Ok(code);
    }
}

async fn write_callback_html(
    stream: &mut tokio::net::TcpStream,
    ok: bool,
    message: &str,
) -> std::io::Result<()> {
    let status = if ok { "200 OK" } else { "400 Bad Request" };
    let body = format!(
        "<!doctype html><html><head><meta charset='utf-8'><title>AIXNN CLI</title>\
         <style>body{{font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;background:#0b0f17;color:#f8fafc}}\
         .card{{padding:28px;border:1px solid #273244;border-radius:12px;background:#111827;max-width:440px;text-align:center}}</style>\
         </head><body><div class='card'><h2>AIXNN CLI</h2><p>{message}</p></div></body></html>"
    );
    let headers = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(headers.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.shutdown().await
}

// Spawn platform browser opener in a detached background thread and reap it so headless
// hosts never fail, block on child exit, or accumulate zombie processes.
fn try_open_browser(url: &str) {
    let url = url.to_owned();
    std::thread::spawn(move || {
        #[cfg(target_os = "macos")]
        let mut cmd = {
            let mut c = std::process::Command::new("open");
            c.arg(&url);
            c
        };
        #[cfg(target_os = "linux")]
        let mut cmd = {
            let mut c = std::process::Command::new("xdg-open");
            c.arg(&url);
            c
        };
        #[cfg(windows)]
        let mut cmd = {
            let mut c = std::process::Command::new("cmd");
            c.args(["/C", "start", "", &url]);
            c
        };
        #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
        return;

        if let Ok(mut child) = cmd
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            let _ = child.wait();
        }
    });
}

pub fn normalize_base_url(raw: &str) -> Result<Url, String> {
    let trimmed = raw.trim();
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("https://{trimmed}")
    };
    let mut url = Url::parse(&with_scheme).map_err(|e| format!("Invalid server URL: {e}"))?;
    let loopback = url
        .host_str()
        .is_some_and(|h| h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "[::1]");
    if !(url.scheme() == "https" || (url.scheme() == "http" && loopback)) {
        return Err("Control plane URL must use https:// (or http:// on loopback)".into());
    }
    url.set_path("/");
    url.set_query(None);
    url.set_fragment(None);
    Ok(url)
}

fn sanitize_url_for_log(url: &Url) -> String {
    // 仅保留 scheme://host(:port)/path，避免任何查询参数误写入日志或错误文本。
    let mut cleaned = url.clone();
    cleaned.set_query(None);
    cleaned.set_fragment(None);
    cleaned.to_string()
}

fn header_str(headers: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn log_http_response(method: &str, resp: &reqwest::Response) {
    let cf_ray = header_str(resp.headers(), "cf-ray").unwrap_or_else(|| "-".into());
    let req_id = header_str(resp.headers(), "x-request-id").unwrap_or_else(|| "-".into());
    debug_log(
        "http",
        &format!(
            "<-- {} {method} {} cf_ray={cf_ray} request_id={req_id}",
            resp.status().as_u16(),
            sanitize_url_for_log(resp.url())
        ),
    );
}

fn truncate_snippet(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_owned();
    }
    let truncated: String = trimmed.chars().take(max_chars).collect();
    format!("{truncated}...")
}

fn format_http_error(
    method: &str,
    endpoint: &str,
    status: StatusCode,
    parsed_error: Option<&str>,
    request_id: Option<&str>,
    cf_ray: Option<&str>,
    raw_body: &str,
) -> String {
    // 在错误消息中显式带上端点、状态码、request_id、CF-Ray 与响应摘要，方便无抓包环境直接排障。
    let mut out = match parsed_error {
        Some(msg) if !msg.is_empty() => format!("{method} {endpoint} -> HTTP {status}: {msg}"),
        _ => format!("{method} {endpoint} -> HTTP {status}"),
    };
    let mut meta = Vec::new();
    if let Some(rid) = request_id.filter(|s| !s.is_empty()) {
        meta.push(format!("request_id={rid}"));
    }
    if let Some(ray) = cf_ray.filter(|s| !s.is_empty()) {
        meta.push(format!("cf_ray={ray}"));
    }
    if !meta.is_empty() {
        out.push_str(&format!(" [{}]", meta.join(", ")));
    }
    let snippet = truncate_snippet(raw_body, 512);
    if !snippet.is_empty() && parsed_error.is_none() {
        out.push_str(&format!(" body={snippet}"));
    } else if !snippet.is_empty() && parsed_error.is_some() {
        out.push_str(&format!(" (body={snippet})"));
    }
    out
}

const PROXY_AUTH_HINT: &str = "HTTP 407 Proxy Authentication Required. Check proxy credentials. Run aixnn-cli daemon restart from a shell with working proxy credentials.";

fn request_failure(path: &str, err: &reqwest::Error) -> String {
    use std::error::Error;
    // HTTPS CONNECT failures surface as nested transport errors. Never print the chain:
    // proxy URLs can contain passwords.
    let mut cause = err.source();
    while let Some(source) = cause {
        let msg = source.to_string().to_ascii_lowercase();
        if msg.contains("proxy authorization required")
            || msg.contains("proxy authentication required")
        {
            return format!("Request to {path} failed: {PROXY_AUTH_HINT}");
        }
        cause = source.source();
    }
    let hint = if err.is_timeout() {
        " (timeout)"
    } else if err.is_connect() {
        " (connection failed, check network and proxy settings)"
    } else {
        ""
    };
    format!("Request to {path} failed{hint}: {err}")
}

async fn read_error_body(method: &str, resp: reqwest::Response) -> String {
    let endpoint = sanitize_url_for_log(resp.url());
    let status = resp.status();
    if status == reqwest::StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        return format!("{method} {endpoint}: {PROXY_AUTH_HINT}");
    }
    let cf_ray = header_str(resp.headers(), "cf-ray");
    let header_rid = header_str(resp.headers(), "x-request-id");
    let text = resp.text().await.unwrap_or_default();
    if let Ok(json) = serde_json::from_str::<Value>(&text) {
        let msg = json.get("error").and_then(Value::as_str);
        if msg == Some("web_ssh_primary_unsupported") {
            return "WebSSH is unavailable with a primary device. Use a direct OpenSSH link instead.".into();
        }
        let body_rid = json
            .get("request_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let rid = header_rid.or(body_rid);
        return format_http_error(
            method,
            &endpoint,
            status,
            msg,
            rid.as_deref(),
            cf_ray.as_deref(),
            &text,
        );
    }
    format_http_error(
        method,
        &endpoint,
        status,
        None,
        header_rid.as_deref(),
        cf_ray.as_deref(),
        &text,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn loopback_pkce_callback_roundtrip_accepts_matching_state_and_exchanges_code() {
        let (verifier, challenge) = generate_pkce_pair().unwrap();
        assert_eq!(verifier.len(), 43);
        assert_eq!(challenge.len(), 43);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = "state_test_123456";

        let server = tokio::spawn(async move { await_loopback_callback(listener, state).await });

        let client = Client::new();
        // Browser favicon probes and stale state callbacks must not abort the real callback.
        let favicon = client
            .get(format!("http://{addr}/favicon.ico"))
            .send()
            .await
            .unwrap();
        assert_eq!(favicon.status(), StatusCode::NOT_FOUND);
        let stale = client
            .get(format!("http://{addr}/callback?code=bad&state=wrong_state"))
            .send()
            .await
            .unwrap();
        assert_eq!(stale.status(), StatusCode::BAD_REQUEST);

        let resp = client
            .get(format!(
                "http://{addr}/callback?code=auth_code_xyz&state={state}"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let received_code = server.await.unwrap().unwrap();
        assert_eq!(received_code, "auth_code_xyz");
    }

    #[tokio::test]
    async fn device_flow_mock_server_handles_pending_slow_down_and_token() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = hits.clone();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let step = hits_clone.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let (status, body) = match step {
                    0 => (
                        "200 OK",
                        json!({
                            "device_code": "dev_secret_123",
                            "user_code": "ABCD-EFGH",
                            "verification_uri": format!("http://{addr}/cli-auth/"),
                            "verification_uri_complete": format!("http://{addr}/cli-auth/?user_code=ABCD-EFGH"),
                            "expires_in": 600,
                            "interval": 2
                        })
                        .to_string(),
                    ),
                    1 => (
                        "400 Bad Request",
                        json!({
                            "error": "authorization_pending",
                            "error_description": "pending"
                        })
                        .to_string(),
                    ),
                    2 => (
                        "400 Bad Request",
                        json!({
                            "error": "slow_down",
                            "error_description": "slow down",
                            "interval": 5
                        })
                        .to_string(),
                    ),
                    _ => (
                        "200 OK",
                        json!({
                            "token_type": "Bearer",
                            "access_token": "tok_oauth_final",
                            "account_id": uuid::Uuid::new_v4().to_string(),
                            "email": "dev@example.com",
                            "expires_at": (Utc::now() + chrono::Duration::days(7)).to_rfc3339(),
                            "expires_in": 604800,
                            "scope": "cli:full"
                        })
                        .to_string(),
                    ),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let api = CliApiClient::new(&format!("http://{addr}"), None).unwrap();
        let started = api
            .oauth_start_device_flow(Some("box"), "cli:full")
            .await
            .unwrap();
        assert_eq!(started.user_code, "ABCD-EFGH");
        assert!(matches!(
            api.oauth_poll_device_token(&started.device_code)
                .await
                .unwrap(),
            DevicePollOutcome::Pending
        ));
        assert!(matches!(
            api.oauth_poll_device_token(&started.device_code)
                .await
                .unwrap(),
            DevicePollOutcome::SlowDown(5)
        ));
        match api
            .oauth_poll_device_token(&started.device_code)
            .await
            .unwrap()
        {
            DevicePollOutcome::Token(tok) => assert_eq!(tok.access_token, "tok_oauth_final"),
            other => panic!("unexpected poll outcome: {other:?}"),
        }
    }

    #[test]
    fn login_outcome_deserializes_backend_tagged_variants() {
        let auth_json = json!({
            "status": "authenticated",
            "access_token": "tok_123",
            "account_id": "acc_123",
            "expires_at": "2026-12-10T00:00:00Z"
        });
        let auth: LoginOutcome = serde_json::from_value(auth_json).expect("authenticated parses");
        assert!(matches!(auth, LoginOutcome::Authenticated { .. }));

        let mfa_json = json!({
            "status": "mfa_required",
            "challenge_token": "chal_456",
            "expires_at": "2026-12-10T00:00:00Z"
        });
        let mfa: LoginOutcome = serde_json::from_value(mfa_json).expect("mfa_required parses");
        match mfa {
            LoginOutcome::MfaRequired {
                status,
                challenge_token,
                ..
            } => {
                assert_eq!(status.as_deref(), Some("mfa_required"));
                assert_eq!(challenge_token, "chal_456");
            }
            other => panic!("expected MfaRequired, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn auto_oauth_dual_mode_succeeds_via_pkce_while_device_polls() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let (status, body) = if req.starts_with("POST /v1/oauth/device/code") {
                    (
                        "200 OK",
                        json!({
                            "device_code": "dev_dual_pkce",
                            "user_code": "PKCE-2026",
                            "verification_uri": format!("http://{addr}/cli-auth/"),
                            "verification_uri_complete": format!("http://{addr}/cli-auth/?user_code=PKCE-2026"),
                            "expires_in": 600,
                            "interval": 2
                        })
                        .to_string(),
                    )
                } else if req.contains("authorization_code") {
                    (
                        "200 OK",
                        json!({
                            "token_type": "Bearer",
                            "access_token": "tok_pkce_winner",
                            "account_id": uuid::Uuid::new_v4().to_string(),
                            "email": "pkce@example.com",
                            "expires_at": (Utc::now() + chrono::Duration::days(7)).to_rfc3339(),
                            "expires_in": 604800,
                            "scope": "cli:full"
                        })
                        .to_string(),
                    )
                } else {
                    (
                        "400 Bad Request",
                        json!({
                            "error": "authorization_pending",
                            "error_description": "pending"
                        })
                        .to_string(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let (tx, rx) = tokio::sync::oneshot::channel();
        let api = CliApiClient::new(&format!("http://{addr}"), None).unwrap();
        let login_task = tokio::spawn(async move {
            run_auto_oauth_login_with_hook(&api, "cli:full", false, Some(tx)).await
        });

        let (cb_port, state) = rx.await.expect("pkce loopback listener bound");
        let resp = Client::new()
            .get(format!(
                "http://127.0.0.1:{cb_port}/callback?code=auth_dual_ok&state={state}"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let session = login_task
            .await
            .unwrap()
            .expect("PKCE wins while device polls");
        assert_eq!(session.access_token, "tok_pkce_winner");
        assert_eq!(session.email.as_deref(), Some("pkce@example.com"));
    }

    #[tokio::test]
    async fn auto_oauth_dual_mode_succeeds_via_device_without_browser() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let (status, body) = if req.starts_with("POST /v1/oauth/device/code") {
                    (
                        "200 OK",
                        json!({
                            "device_code": "dev_dual_device",
                            "user_code": "DEVC-2026",
                            "verification_uri": format!("http://{addr}/cli-auth/"),
                            "verification_uri_complete": format!("http://{addr}/cli-auth/?user_code=DEVC-2026"),
                            "expires_in": 600,
                            "interval": 1
                        })
                        .to_string(),
                    )
                } else {
                    (
                        "200 OK",
                        json!({
                            "token_type": "Bearer",
                            "access_token": "tok_device_winner",
                            "account_id": uuid::Uuid::new_v4().to_string(),
                            "email": "device@example.com",
                            "expires_at": (Utc::now() + chrono::Duration::days(7)).to_rfc3339(),
                            "expires_in": 604800,
                            "scope": "cli:full"
                        })
                        .to_string(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let api = CliApiClient::new(&format!("http://{addr}"), None).unwrap();
        let session = run_auto_oauth_login(&api, "cli:full", false)
            .await
            .expect("Device flow wins without loopback callback");
        assert_eq!(session.access_token, "tok_device_winner");
        assert_eq!(session.email.as_deref(), Some("device@example.com"));
    }

    #[test]
    fn endpoint_wire_deserializes_backend_authorization_id_and_legacy_access_grant_id() {
        let expires_at = (Utc::now() + chrono::Duration::minutes(5)).to_rfc3339();
        let backend_payload = json!({
            "session_expires_at": expires_at,
            "credential_kind": "invitation",
            "direct_session_id": "11111111-1111-1111-1111-111111111111",
            "authorization_id": "22222222-2222-2222-2222-222222222222",
            "candidate": "10.0.0.2:4433",
            "candidates": ["10.0.0.2:4433", "192.168.1.2:4433"],
            "certificate_der_b64": "AQID",
            "certificate_fingerprint": "a".repeat(64),
            "expires_at": expires_at,
            "relay_candidate": "203.0.113.10:3478",
            "relay_node_id": "33333333-3333-3333-3333-333333333333",
            "relay_route": "0123456789abcdef0123456789abcdef",
            "turn_candidate": "203.0.113.11:3478",
            "relay_registration": "reg_tok",
            "relay_websocket_url": "wss://relay.aixnn.com/v1/relay/ws"
        });
        let wire: EndpointWire =
            serde_json::from_value(backend_payload).expect("deserialize backend payload");
        assert_eq!(
            wire.direct_session_id,
            "11111111-1111-1111-1111-111111111111"
        );
        assert_eq!(wire.access_grant_id, "22222222-2222-2222-2222-222222222222");
        assert_eq!(wire.candidates.len(), 2);
        assert_eq!(
            wire.relay_websocket_url.as_deref(),
            Some("wss://relay.aixnn.com/v1/relay/ws")
        );

        let legacy_payload = json!({
            "direct_session_id": "44444444-4444-4444-4444-444444444444",
            "access_grant_id": "55555555-5555-5555-5555-555555555555",
            "certificate_der_b64": "AQID",
            "certificate_fingerprint": "b".repeat(64),
            "expires_at": expires_at
        });
        let legacy: EndpointWire =
            serde_json::from_value(legacy_payload).expect("deserialize legacy payload");
        assert_eq!(
            legacy.access_grant_id,
            "55555555-5555-5555-5555-555555555555"
        );
    }

    #[tokio::test]
    async fn connect_407_explains_session_proxy_without_credentials() {
        crate::cli::init_tls();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0; 4096];
            socket.read(&mut buf).await.unwrap();
            socket
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
                )
                .await
                .unwrap();
        });
        let client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(format!("http://user:secret@{addr}")).unwrap())
            .build()
            .unwrap();
        let err = client
            .get("https://example.invalid/v1/auth/me")
            .send()
            .await
            .unwrap_err();
        let message = request_failure("v1/auth/me", &err);
        assert!(
            message.contains("407") && message.contains("daemon restart"),
            "{message}"
        );
        assert!(!message.contains("secret"));
    }

    #[tokio::test]
    async fn api_client_sends_user_agent_and_formats_rich_500_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (ua_tx, ua_rx) = tokio::sync::oneshot::channel::<String>();
        let mut ua_tx = Some(ua_tx);

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                if let Some(tx) = ua_tx.take() {
                    let ua_line = req
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("user-agent:"))
                        .unwrap_or("")
                        .to_owned();
                    let _ = tx.send(ua_line);
                }
                let body = r#"{"error":"internal server error","request_id":"req-abc-123"}"#;
                let resp = format!(
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nCF-RAY: a6b746a92eb190f9-IAD\r\nX-Request-Id: req-abc-123\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let api = CliApiClient::new(&format!("http://{addr}"), None).unwrap();
        let err = api
            .register_device("123456789012", &"a".repeat(64), "muse-box")
            .await
            .unwrap_err();
        let sent_ua = ua_rx.await.unwrap();
        assert!(
            sent_ua.contains(CLI_USER_AGENT),
            "expected User-Agent {CLI_USER_AGENT}, got `{sent_ua}`"
        );
        assert!(err.contains("POST"), "missing method: {err}");
        assert!(err.contains("/v1/devices/register"), "missing endpoint: {err}");
        assert!(err.contains("500"), "missing status: {err}");
        assert!(err.contains("request_id=req-abc-123"), "missing request_id: {err}");
        assert!(err.contains("cf_ray=a6b746a92eb190f9-IAD"), "missing cf_ray: {err}");
        assert!(err.contains("internal server error"), "missing body msg: {err}");
    }

    #[tokio::test]
    async fn cli_primary_approval_polls_lightweight_status_and_attaches_install_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (headers_tx, headers_rx) = tokio::sync::oneshot::channel::<String>();
        tokio::spawn(async move {
            let mut headers_tx = Some(headers_tx);
            let steps = [
                ("POST /v1/device-control/requests ", 409, r#"{"error":"primary_approval_pending"}"#),
                ("POST /v1/device-control/requests/status ", 503, r#"{"error":"unavailable"}"#),
                ("POST /v1/device-control/requests/status ", 200, r#"{"request_id":"req-cli-1","state":"pending"}"#),
                ("POST /v1/device-control/requests/status ", 200, r#"{"request_id":"req-cli-1","state":"approved"}"#),
                ("POST /v1/temporary-access/connect ", 200, r#"{"direct_session_id":"00000000-0000-4000-8000-000000000001","authorization_id":"00000000-0000-4000-8000-000000000002","candidates":["127.0.0.1:4444"],"certificate_der_b64":"AAAA","certificate_fingerprint":"00","expires_at":"2030-01-01T00:00:00Z"}"#),
            ];
            for (expected_prefix, status, body) in steps {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                assert!(req.starts_with(expected_prefix), "got: {req}");
                if expected_prefix.contains("/v1/temporary-access/connect") {
                    if let Some(tx) = headers_tx.take() {
                        let _ = tx.send(req);
                    }
                }
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let api = CliApiClient::new(&format!("http://{addr}"), Some("cli-tok".into()))
            .unwrap()
            .with_device_identity("000111222333".into(), "cli-install-proof".into());
        let mut notified = false;
        api.check_primary_approval_with_timing(
            "000444555666",
            "device.connect",
            Some("terminal"),
            Duration::from_secs(5),
            Duration::from_millis(10),
            || notified = true,
        )
        .await
        .unwrap();
        assert!(notified);

        let wire = api
            .connect_temporary_access_with_policy(
                "000444555666",
                "inv-secret",
                "invitation",
                "terminal",
                "0123456789abcdef0123456789abcdef",
                true,
            )
            .await
            .unwrap();
        assert_eq!(wire.direct_session_id, "00000000-0000-4000-8000-000000000001");
        let raw_connect_req = headers_rx.await.unwrap().to_ascii_lowercase();
        assert!(raw_connect_req.contains("x-aixnn-device-id: 000111222333"));
        assert!(raw_connect_req.contains("x-aixnn-install-proof: cli-install-proof"));
    }
}
