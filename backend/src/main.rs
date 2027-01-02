use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, Path, Query, State,
    },
    http::{
        header::{AUTHORIZATION, ORIGIN},
        HeaderMap, StatusCode,
    },
    response::{IntoResponse, Response},
    routing::{get, patch, post},
    Extension, Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Duration, Utc};
use futures_util::{Sink, SinkExt, StreamExt};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, Rng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use sqlx::{from_row::FromRow, row::Row, transaction::Transaction};
use sqlx_postgres::{PgConnectOptions, PgPool, PgPoolOptions, PgRow, PgSslMode, Postgres};
use std::{
    collections::{HashMap, HashSet},
    env,
    net::{IpAddr, SocketAddr},
    str::FromStr,
    sync::Arc,
    time::Duration as StdDuration,
};
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, Mutex};
use tower_http::trace::TraceLayer;
use uuid::Uuid;
mod cli_oauth;
mod cloudflare_dns;
mod cloudflare_turn;
mod device_enrollment;
mod mdns_ssh;
mod opaque_relay;
mod orca_bridge;
mod primary_device;
mod primary_device_default;
mod relay_registry;
mod signin_region;
mod ssh_gateway;
mod virtual_lan;

const RENDEZVOUS_AUTH_TIMEOUT: StdDuration = StdDuration::from_secs(5);
const RENDEZVOUS_KEEPALIVE_INTERVAL: StdDuration = StdDuration::from_secs(10);
const RENDEZVOUS_WRITE_TIMEOUT: StdDuration = StdDuration::from_secs(5);
const RENDEZVOUS_CLOSE_TIMEOUT: StdDuration = StdDuration::from_millis(200);
const DIRECT_OFFER_ACK_TIMEOUT: StdDuration = StdDuration::from_secs(60);
const BROWSER_ORIGIN: &[u8] = b"https://aixnn.com";
const DELIVERY_WEBHOOK_AUTH_SECRET_ENV: &str = "AIXNN_DELIVERY_WEBHOOK_AUTH_SECRET";
const MFA_TOTP_PERIOD_SECONDS: i64 = 30;
const MFA_TOTP_DIGITS: u32 = 6;
const MFA_CHALLENGE_TTL_MINUTES: i64 = 5;
const MFA_ENROLLMENT_TTL_MINUTES: i64 = 10;
const MFA_RECOVERY_CODE_COUNT: usize = 10;
const DELIVERY_CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(5);
const DELIVERY_REQUEST_TIMEOUT: StdDuration = StdDuration::from_secs(15);
const AUTH_RATE_LIMIT_CLEANUP_SQL: &str = "WITH expired AS (SELECT scope,subject_hash FROM auth_rate_limits WHERE window_started_at < now() - interval '1 hour' ORDER BY window_started_at LIMIT 256 FOR UPDATE SKIP LOCKED) DELETE FROM auth_rate_limits limits USING expired WHERE limits.scope=expired.scope AND limits.subject_hash=expired.subject_hash";

// Full persisted/API vocabulary. Historical grant metadata remains valid and
// readable even where this desktop build does not offer a session path.
const CAPABILITIES: &[&str] = &[
    "device.connect",
    "ssh.terminal",
    "sftp.read",
    "sftp.write",
    "port.forward",
    "network.proxy",
    "usb.view",
    "usb.control",
    "debug.execute",
    "screen.share",
    "desktop.control",
    "clipboard.read",
    "clipboard.write",
    "ai.mcp.generate",
    "ssh.bootstrap",
];

// Active remote-session scopes.
const REMOTE_SESSION_CAPABILITIES: &[&str] = &[
    "device.connect",
    "ssh.terminal",
    "sftp.read",
    "sftp.write",
    "port.forward",
    "network.proxy",
    "usb.control",
    "screen.share",
    "desktop.control",
    "clipboard.read",
    "clipboard.write",
];

#[derive(Clone)]
pub(crate) struct AppState {
    db: PgPool,
    device_enrollment_origin: String,
    session_ttl: Duration,
    mfa_secret_encryption_key: [u8; 32],
    personal_relay_secret: [u8; 32],
    // Shared Orca pairing hub so HTTP revocation endpoints immediately tear down live sockets.
    orca_hub: orca_bridge::Hub,
    // Optional Cloudflare DNS/Origin Rule client for automatic trusted TLS on personal relays.
    cloudflare_dns: Option<cloudflare_dns::CloudflareDnsClient>,
    verification_delivery: VerificationDelivery,
    password_reset_delivery: PasswordResetDelivery,
    signaling: SignalingHub,
    turn: Option<TurnConfig>,
    relay_registry: relay_registry::Config,
    relay_registration_key: Option<[u8; 32]>,
    relay_websocket_url: Option<String>,
    relay_websocket: Option<opaque_relay::WebSocketRelay>,
    virtual_lan_hub: virtual_lan::TunnelHub,
    // Tracks pending/active MagicDNS WebSSH & SSH Gateway sessions so token or device revocation terminates them immediately.
    webssh_hub: mdns_ssh::WebSshHub,
    // Tracks connected Relay nodes' live running versions & remote update state over /v1/internal/relay/events-ws.
    relay_runtime: relay_registry::RelayRuntimeHub,
    // Public TCP SSH gateway host/port surfaced in newly issued MagicDNS SSH token responses.
    ssh_gateway_host: String,
    ssh_gateway_port: u16,
    // 轻量主设备审批轮询的短期安装凭据校验缓存。
    primary_proof_cache: primary_device::ProofCache,
}
#[derive(Clone)]
struct TurnConfig {
    host: String,
    shared_secret: String,
}

#[derive(Clone, Default)]
struct SignalingHub {
    inner: Arc<Mutex<SignalPeers>>,
}
#[derive(Default)]
struct SignalPeers {
    devices: HashMap<String, DeviceSignalPeer>,
    direct_offer_acks: HashMap<(Uuid, Uuid), oneshot::Sender<Result<OfferConsent, DirectOfferFailure>>>,
    accounts: HashMap<Uuid, (Uuid, mpsc::Sender<Message>)>,
}
struct DeviceSignalPeer {
    connection: Uuid,
    sender: mpsc::Sender<Message>,
    cancellation: mpsc::UnboundedSender<()>,
    receiver: ReceiverAdvertisement,
}

/// Standard CTUN devices (`desktop` and `headless_cli`) share direct-offer
/// and install-proof claim flows, while distinguishing headless CLI nodes in UI.
fn is_standard_ctun_form_factor(form_factor: &str) -> bool {
    matches!(form_factor, "desktop" | "headless_cli")
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReceiverAdvertisement {
    form_factor: String,
    receiver_policy_version: Option<u32>,
    #[serde(default)]
    allowed_owner_scopes: Vec<String>,
    #[serde(default = "ready_receiver")]
    receiver_readiness: String,
    // Connection-local wire capability, not persisted receiver policy metadata.
    #[serde(skip)]
    supports_finite_session_expiry: bool,
}

fn ready_receiver() -> String {
    "ready".into()
}

impl Default for ReceiverAdvertisement {
    fn default() -> Self {
        Self {
            form_factor: "desktop".into(),
            receiver_policy_version: None,
            allowed_owner_scopes: vec![],
            receiver_readiness: ready_receiver(),
            supports_finite_session_expiry: false,
        }
    }
}

impl ReceiverAdvertisement {
    fn parse(value: &Value, form_factor: &str) -> Option<Self> {
        let receiver = Self {
            form_factor: match value.get("form_factor") {
                Some(value) => value.as_str()?.to_owned(),
                None if is_standard_ctun_form_factor(form_factor) => form_factor.to_owned(),
                None => "desktop".into(),
            },
            receiver_policy_version: match value.get("receiver_policy_version") {
                Some(value) if value.as_u64() == Some(1) => Some(1),
                Some(_) => return None,
                None if is_standard_ctun_form_factor(form_factor) => None,
                None => return None,
            },
            allowed_owner_scopes: match value.get("allowed_owner_scopes") {
                Some(value) => serde_json::from_value(value.clone()).ok()?,
                None => vec![],
            },
            receiver_readiness: match value.get("receiver_readiness") {
                Some(value) => value.as_str()?.to_owned(),
                None if form_factor == "android_wireless" => "mobile_foreground_required".into(),
                None => ready_receiver(),
            },
            supports_finite_session_expiry: is_standard_ctun_form_factor(form_factor)
                && value
                    .get("supports_finite_session_expiry")
                    .and_then(Value::as_bool)
                    == Some(true),
        };
        let scopes = &receiver.allowed_owner_scopes;
        // AgentMesh owner scopes are retired; only empty scopes remain valid.
        (receiver.form_factor == form_factor
            && matches!(
                receiver.receiver_readiness.as_str(),
                "ready"
                    | "awaiting_confirmation"
                    | "mobile_foreground_required"
                    | "paused"
                    | "isolated"
            )
            && (form_factor == "android_wireless"
                || receiver.receiver_readiness != "mobile_foreground_required")
            && scopes.is_empty())
        .then_some(receiver)
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum ApprovalMode {
    #[default]
    Interactive,
    OwnerPolicy,
}
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
enum DirectOfferFailure {
    #[error("offline")]
    Offline,
    #[error("denied")]
    Denied,
    #[error("timeout")]
    Timeout,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OfferConsent {
    Once,
    Always,
}

type QueuedDirectOffer = (Uuid, oneshot::Receiver<Result<OfferConsent, DirectOfferFailure>>);

impl SignalPeers {
    fn offer_peer(&self, device_id: &str) -> Result<&DeviceSignalPeer, DirectOfferFailure> {
        self.devices
            .get(device_id)
            .filter(|peer| !peer.sender.is_closed())
            .ok_or(DirectOfferFailure::Offline)
    }
}

impl SignalingHub {
    #[cfg(test)]
    async fn put_device(
        &self,
        id: String,
        tx: mpsc::Sender<Message>,
    ) -> (Uuid, mpsc::UnboundedReceiver<()>) {
        let connection = Uuid::new_v4();
        let cancellation = self
            .register_device(id, connection, tx, ReceiverAdvertisement::default())
            .await;
        (connection, cancellation)
    }

    async fn register_device(
        &self,
        id: String,
        connection: Uuid,
        tx: mpsc::Sender<Message>,
        receiver: ReceiverAdvertisement,
    ) -> mpsc::UnboundedReceiver<()> {
        let (cancellation_tx, cancellation_rx) = mpsc::unbounded_channel();
        let superseded = {
            let mut peers = self.inner.lock().await;
            let superseded = peers.devices.insert(
                id,
                DeviceSignalPeer {
                    connection,
                    sender: tx,
                    cancellation: cancellation_tx,
                    receiver,
                },
            );
            if let Some(peer) = &superseded {
                Self::remove_direct_offer_waiters(&mut peers, peer.connection);
            }
            superseded
        };
        if let Some(peer) = superseded {
            let _ = peer.cancellation.send(());
        }
        cancellation_rx
    }
    async fn put_account(&self, id: Uuid, tx: mpsc::Sender<Message>) -> (Uuid, Option<Uuid>) {
        let connection = Uuid::new_v4();
        let replaced = self
            .inner
            .lock()
            .await
            .accounts
            .insert(id, (connection, tx));
        (connection, replaced.map(|(id, _)| id))
    }
    fn remove_direct_offer_waiters(peers: &mut SignalPeers, connection: Uuid) {
        peers
            .direct_offer_acks
            .retain(|(waiter_connection, _), _| *waiter_connection != connection);
    }
    async fn remove_device(&self, id: &str, connection: Uuid) -> bool {
        let mut peers = self.inner.lock().await;
        if peers
            .devices
            .get(id)
            .is_some_and(|peer| peer.connection == connection)
        {
            peers.devices.remove(id);
            Self::remove_direct_offer_waiters(&mut peers, connection);
            true
        } else {
            false
        }
    }
    async fn remove_account(&self, id: Uuid, connection: Uuid) {
        let mut peers = self.inner.lock().await;
        if peers
            .accounts
            .get(&id)
            .is_some_and(|(active, _)| *active == connection)
        {
            peers.accounts.remove(&id);
        }
    }
    fn try_send_device(peers: &mut SignalPeers, id: &str, value: Value) -> bool {
        let Some(peer) = peers.devices.get(id) else {
            return false;
        };
        Self::try_send_device_for_connection(peers, id, peer.connection, value)
    }
    fn try_send_device_for_connection(
        peers: &mut SignalPeers,
        id: &str,
        connection: Uuid,
        value: Value,
    ) -> bool {
        let Some(peer) = peers.devices.get(id) else {
            return false;
        };
        if peer.connection != connection {
            return false;
        }
        match peer.sender.try_send(Message::Text(value.to_string())) {
            Ok(()) => true,
            Err(_) => {
                if let Some(peer) = peers.devices.remove(id) {
                    let _ = peer.cancellation.send(());
                }
                Self::remove_direct_offer_waiters(peers, connection);
                false
            }
        }
    }
    async fn send_device(&self, id: &str, value: Value) -> bool {
        let mut peers = self.inner.lock().await;
        Self::try_send_device(&mut peers, id, value)
    }
    /// Reports whether the device currently maintains an active signaling channel.
    async fn is_device_online(&self, id: &str) -> bool {
        let peers = self.inner.lock().await;
        peers.devices.contains_key(id)
    }
    async fn send_device_for_connection(&self, id: &str, connection: Uuid, value: Value) -> bool {
        let mut peers = self.inner.lock().await;
        Self::try_send_device_for_connection(&mut peers, id, connection, value)
    }
    async fn supports_finite_session_expiry(&self, id: &str) -> bool {
        self.inner.lock().await.devices.get(id).is_some_and(|peer| {
            !peer.sender.is_closed() && peer.receiver.supports_finite_session_expiry
        })
    }
    pub(crate) async fn queue_direct_offer(
        &self,
        device_id: &str,
        direct_session_id: Uuid,
        value: Value,
    ) -> Result<QueuedDirectOffer, DirectOfferFailure> {
        self.queue_direct_offer_with_deadline_support(device_id, direct_session_id, value, false)
            .await
    }
    async fn queue_direct_offer_with_deadline_support(
        &self,
        device_id: &str,
        direct_session_id: Uuid,
        value: Value,
        needs_extended_deadline: bool,
    ) -> Result<QueuedDirectOffer, DirectOfferFailure> {
        let mut peers = self.inner.lock().await;
        let peer = peers.offer_peer(device_id)?;
        // The receiver may have been replaced while the session was committed.
        if needs_extended_deadline && !peer.receiver.supports_finite_session_expiry {
            return Err(DirectOfferFailure::Offline);
        }
        let connection = peer.connection;
        let (ack_tx, ack_rx) = oneshot::channel();
        // The acknowledgement waiter must exist before the offer is queued: a
        // local device can consume its queue immediately after try_send.
        peers
            .direct_offer_acks
            .insert((connection, direct_session_id), ack_tx);
        if Self::try_send_device_for_connection(&mut peers, device_id, connection, value) {
            Ok((connection, ack_rx))
        } else {
            Err(DirectOfferFailure::Offline)
        }
    }
    async fn resolve_direct_offer(
        &self,
        connection: Uuid,
        direct_session_id: Uuid,
        decision: Result<OfferConsent, DirectOfferFailure>,
    ) -> bool {
        self.inner
            .lock()
            .await
            .direct_offer_acks
            .remove(&(connection, direct_session_id))
            .is_some_and(|waiter| waiter.send(decision).is_ok())
    }
    async fn wait_for_direct_offer(
        &self,
        (connection, ack): QueuedDirectOffer,
        direct_session_id: Uuid,
        deadline: StdDuration,
    ) -> Result<OfferConsent, DirectOfferFailure> {
        match tokio::time::timeout(deadline, ack).await {
            Ok(Ok(decision)) => decision,
            Ok(Err(_)) => Err(DirectOfferFailure::Offline),
            Err(_) => {
                self.inner
                    .lock()
                    .await
                    .direct_offer_acks
                    .remove(&(connection, direct_session_id));
                Err(DirectOfferFailure::Timeout)
            }
        }
    }
    async fn revoke_device_connections(&self, device_id: &str) {
        // Queue the close on the same connection, after its revocations. Never
        // wait for the next heartbeat or let a replacement inherit the close.
        let mut peers = self.inner.lock().await;
        let notice = json!({"type":"device_lifecycle_revoked","device_id":device_id});
        if !Self::try_send_device(&mut peers, device_id, notice) {
            return;
        }
        if let Some(peer) = peers.devices.get(device_id) {
            if peer.sender.try_send(Message::Close(None)).is_err() {
                let _ = peer.cancellation.send(());
                let connection = peer.connection;
                peers.devices.remove(device_id);
                Self::remove_direct_offer_waiters(&mut peers, connection);
            }
        }
    }
}

fn delivery_webhook_url(url: String) -> Result<String, &'static str> {
    let parsed =
        reqwest::Url::parse(&url).map_err(|_| "delivery webhook URL must be valid HTTPS")?;
    if parsed.scheme() != "https" {
        return Err("delivery webhook URL must use https");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("delivery webhook URL must not include credentials");
    }
    Ok(url)
}

fn delivery_webhook_auth_secret(secret: Option<String>) -> Result<String, &'static str> {
    let secret = secret
        .filter(|value| !value.trim().is_empty())
        .ok_or("AIXNN_DELIVERY_WEBHOOK_AUTH_SECRET is required for delivery webhooks")?;
    reqwest::header::HeaderValue::from_str(&format!("Bearer {secret}"))
        .map_err(|_| "AIXNN_DELIVERY_WEBHOOK_AUTH_SECRET must be a valid HTTP header value")?;
    Ok(secret)
}

fn delivery_http_client() -> Result<reqwest::Client, &'static str> {
    reqwest::Client::builder()
        .connect_timeout(DELIVERY_CONNECT_TIMEOUT)
        .timeout(DELIVERY_REQUEST_TIMEOUT)
        .build()
        .map_err(|_| "unable to initialize delivery HTTP client")
}

#[derive(Clone)]
struct ResendEmailDelivery {
    client: reqwest::Client,
    api_key: String,
    from: String,
    domain: String,
}

impl ResendEmailDelivery {
    async fn send_token_email(
        &self,
        email: &str,
        subject: &str,
        path: &str,
        token: &str,
        expires_at: DateTime<Utc>,
    ) -> ApiResult<()> {
        let link = public_token_link(&self.domain, path, token)?;
        let text = format!(
            "Open this aixnn link before {expires_at}: {link}\n\nVerification code: {token}\n\nIf you did not request this, ignore this email."
        );
        let html = format!(
            "<p>Open this aixnn link before <strong>{expires_at}</strong>:</p><p><a href=\"{link}\">{link}</a></p><p>Verification code: <code>{token}</code></p><p>If you did not request this, ignore this email.</p>"
        );
        let response = self
            .client
            .post("https://api.resend.com/emails")
            .bearer_auth(&self.api_key)
            .json(&json!({
                "from": self.from,
                "to": [email],
                "subject": subject,
                "text": text,
                "html": html,
            }))
            .send()
            .await;
        match response {
            Ok(response) if response.status().is_success() => Ok(()),
            _ => Err(ApiError::Internal),
        }
    }
}

#[derive(Clone)]
enum PasswordResetDelivery {
    Webhook {
        client: reqwest::Client,
        url: String,
        auth_secret: String,
    },
    Resend(ResendEmailDelivery),
    ExplicitDevelopmentResponse,
}
impl PasswordResetDelivery {
    fn from_config(
        webhook_url: Option<String>,
        webhook_auth_secret: Option<String>,
        email_delivery: Option<ResendEmailDelivery>,
        app_env: AppEnvironment,
        token_exposure_enabled: bool,
    ) -> Result<Self, &'static str> {
        if let Some(url) = webhook_url {
            return Ok(Self::Webhook {
                client: delivery_http_client()?,
                url: delivery_webhook_url(url)?,
                auth_secret: delivery_webhook_auth_secret(webhook_auth_secret)?,
            });
        }
        if let Some(delivery) = email_delivery {
            return Ok(Self::Resend(delivery));
        }
        if app_env == AppEnvironment::Development && token_exposure_enabled {
            Ok(Self::ExplicitDevelopmentResponse)
        } else {
            Err("configure password reset delivery with PASSWORD_RESET_DELIVERY_WEBHOOK_URL or RESEND_API_KEY/RESEND_FROM_EMAIL")
        }
    }
    async fn deliver(
        &self,
        email: &str,
        token: &str,
        expires_at: DateTime<Utc>,
    ) -> ApiResult<Option<String>> {
        match self {
            Self::ExplicitDevelopmentResponse => Ok(Some(token.to_owned())),
            Self::Webhook {
                client,
                url,
                auth_secret,
            } => match client
                .post(url)
                .bearer_auth(auth_secret)
                .json(&json!({"email": email, "password_reset_token": token, "expires_at": expires_at}))
                .send()
                .await
            {
                Ok(response) if response.status().is_success() => Ok(None),
                _ => Err(ApiError::Internal),
            },
            Self::Resend(delivery) => {
                delivery
                    .send_token_email(email, "Reset your aixnn password", "/password-reset", token, expires_at)
                    .await?;
                Ok(None)
            }
        }
    }
}

#[derive(Clone)]
enum VerificationDelivery {
    Webhook {
        client: reqwest::Client,
        url: String,
        auth_secret: String,
    },
    Resend(ResendEmailDelivery),
    ExplicitDevelopmentResponse,
}
enum CodePurpose {
    Signin,
    PrimaryRecovery,
}

impl VerificationDelivery {
    async fn deliver_code(
        &self,
        email: &str,
        code: &str,
        expires_at: DateTime<Utc>,
        purpose: CodePurpose,
    ) -> ApiResult<Option<String>> {
        let purpose_name = match purpose {
            CodePurpose::Signin => "email_signin",
            CodePurpose::PrimaryRecovery => "primary_device_recovery",
        };
        match self {
            Self::ExplicitDevelopmentResponse => Ok(Some(code.to_owned())),
            Self::Webhook {
                client,
                url,
                auth_secret,
            } => {
                let response = client.post(url).bearer_auth(auth_secret).json(&json!({"email":email,"verification_token":code,"expires_at":expires_at,"purpose":purpose_name})).send().await.map_err(|_| ApiError::Internal)?;
                if response.status().is_success() {
                    Ok(None)
                } else {
                    Err(ApiError::Internal)
                }
            }
            Self::Resend(delivery) => {
                let (subject, text, html) = match purpose {
                    CodePurpose::Signin => (
                        "Your aixnn sign-in code",
                        format!("Your aixnn sign-in code: {code}\n\nEnter this six-digit code in the aixnn app before {expires_at}. If you did not request this, ignore this email."),
                        format!("<p>Your aixnn sign-in code:</p><p><strong>{code}</strong></p><p>Enter this code in the aixnn app before {expires_at}. If you did not request this, ignore this email.</p>"),
                    ),
                    CodePurpose::PrimaryRecovery => {
                        let warning = "此验证码将更换主设备并使原主设备的审批失效。请勿转发。如非本人操作，请忽略。";
                        let detail = "This code changes your primary device and invalidates previous approvals. Never share it. Ignore this email if you did not request it.";
                        (
                            "aixnn 更换主设备验证码 / Change primary device",
                            format!("{code}\n\n{warning}\n{detail}\n有效期至 / Expires at {expires_at}"),
                            format!("<p><strong>{code}</strong></p><p>{warning}</p><p>{detail}</p><p>有效期至 / Expires at {expires_at}</p>"),
                        )
                    }
                };
                let response = delivery.client.post("https://api.resend.com/emails")
                    .bearer_auth(&delivery.api_key)
                    .json(&json!({"from":delivery.from,"to":[email],"subject":subject,"text":text,"html":html}))
                    .send().await.map_err(|_| ApiError::Internal)?;
                if response.status().is_success() {
                    Ok(None)
                } else {
                    Err(ApiError::Internal)
                }
            }
        }
    }
    fn from_config(
        webhook_url: Option<String>,
        webhook_auth_secret: Option<String>,
        email_delivery: Option<ResendEmailDelivery>,
        app_env: AppEnvironment,
        token_exposure_enabled: bool,
    ) -> Result<Self, &'static str> {
        if let Some(url) = webhook_url {
            return Ok(Self::Webhook {
                client: delivery_http_client()?,
                url: delivery_webhook_url(url)?,
                auth_secret: delivery_webhook_auth_secret(webhook_auth_secret)?,
            });
        }
        if let Some(delivery) = email_delivery {
            return Ok(Self::Resend(delivery));
        }
        if app_env == AppEnvironment::Development && token_exposure_enabled {
            Ok(Self::ExplicitDevelopmentResponse)
        } else {
            Err("configure verification delivery with VERIFICATION_DELIVERY_WEBHOOK_URL or RESEND_API_KEY/RESEND_FROM_EMAIL")
        }
    }
    async fn deliver(
        &self,
        email: &str,
        token: &str,
        expires_at: DateTime<Utc>,
    ) -> ApiResult<Option<String>> {
        match self {
            Self::ExplicitDevelopmentResponse => Ok(Some(token.to_owned())),
            Self::Webhook {
                client,
                url,
                auth_secret,
            } => match client
                .post(url)
                .bearer_auth(auth_secret)
                .json(
                    &json!({"email": email, "verification_token": token, "expires_at": expires_at}),
                )
                .send()
                .await
            {
                Ok(response) if response.status().is_success() => Ok(None),
                _ => Err(ApiError::Internal),
            },
            Self::Resend(delivery) => {
                delivery
                    .send_token_email(
                        email,
                        "Verify your aixnn email",
                        "/verify",
                        token,
                        expires_at,
                    )
                    .await?;
                Ok(None)
            }
        }
    }
}

#[derive(Debug, Error)]
pub(crate) enum ApiError {
    #[error("{0}")]
    BadRequest(&'static str),
    #[error("authentication required")]
    Unauthorized,
    // 区分账号登录态过期与设备安全码/临时密码鉴权失败，两者保持 HTTP 401 语义，
    // 但向客户端暴露不同的错误标识，避免设备安全码失效误触发账号登出。
    #[error("credential_unauthorized")]
    CredentialUnauthorized,
    #[error("forbidden")]
    Forbidden,
    #[error("not found")]
    NotFound,
    #[error("conflict")]
    Conflict,
    #[error("{0}")]
    ConnectionConflict(&'static str),
    #[error("too many requests")]
    RateLimited,
    #[error("too many requests")]
    RateLimitedFor(u64),
    #[error("internal server error")]
    Internal,
    #[error("{0}")]
    ServiceUnavailable(&'static str),
}
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized | Self::CredentialUnauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Conflict | Self::ConnectionConflict(_) => StatusCode::CONFLICT,
            Self::RateLimited | Self::RateLimitedFor(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            Self::ServiceUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
        };
        let mut response = (status, Json(json!({"error": self.to_string()}))).into_response();
        if let Self::RateLimitedFor(seconds) = self {
            response.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                axum::http::HeaderValue::from(seconds),
            );
        }
        response
    }
}
pub(crate) type ApiResult<T> = Result<T, ApiError>;

/// 每个 HTTP 请求的关联 ID，用于将客户端错误提示与服务端日志 / Cloudflare CF-Ray 精确关联。
#[allow(dead_code)]
#[derive(Clone, Debug)]
pub(crate) struct RequestId(pub String);

fn valid_request_id(raw: &str) -> bool {
    !raw.is_empty() && raw.len() <= 64 && raw.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// 为每个请求注入并回传 `x-request-id`，同时在 5xx 响应时记录日志并补充 JSON `request_id` 字段，
/// 避免现场排障时仅能靠时间戳猜测服务端异常。仅在 5xx 时读取响应体，确保 WebSocket 等流式响应零缓冲。
async fn request_id_middleware(
    mut req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Response {
    let rid = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| valid_request_id(s))
        .map(str::to_owned)
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let cf_ray = req
        .headers()
        .get("cf-ray")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-")
        .to_owned();
    req.extensions_mut().insert(RequestId(rid.clone()));

    let mut response = next.run(req).await;
    if let Ok(header_val) = axum::http::HeaderValue::from_str(&rid) {
        response.headers_mut().insert(
            axum::http::header::HeaderName::from_static("x-request-id"),
            header_val,
        );
    }

    if response.status().is_server_error() {
        let status = response.status();
        tracing_message(&format!(
            "http_5xx request_id={rid} cf_ray={cf_ray} method={method} path={path} status={status}"
        ));
        let (mut parts, body) = response.into_parts();
        if let Ok(bytes) = axum::body::to_bytes(body, 4096).await {
            if let Ok(mut parsed) = serde_json::from_slice::<Value>(&bytes) {
                if let Some(obj) = parsed.as_object_mut() {
                    if !obj.contains_key("request_id") {
                        obj.insert("request_id".to_owned(), json!(rid));
                        if let Ok(updated) = serde_json::to_vec(&parsed) {
                            parts.headers.remove(axum::http::header::CONTENT_LENGTH);
                            return Response::from_parts(parts, axum::body::Body::from(updated));
                        }
                    }
                }
            }
            return Response::from_parts(parts, axum::body::Body::from(bytes));
        }
        return (
            status,
            Json(json!({"error": "internal server error", "request_id": rid})),
        )
            .into_response();
    }

    response
}

#[derive(Deserialize)]
struct RegisterRequest {
    email: String,
    password: Option<String>,
}
#[derive(Serialize)]
struct RegisterResponse {
    account_id: Uuid,
    expires_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verification_token: Option<String>,
}
#[derive(Deserialize)]
struct VerifyRequest {
    token: String,
    password: Option<String>,
    #[serde(default)]
    check_only: bool,
}
#[derive(Deserialize)]
struct LoginRequest {
    email: String,
    password: String,
}
#[derive(Deserialize)]
struct EmailSigninRequest {
    email: String,
}
#[derive(Deserialize)]
struct InitialPasswordRequest {
    password: String,
}
#[derive(Serialize)]
struct AccountProfile {
    account_id: Uuid,
    email: String,
    password_configured: bool,
    has_primary_device: bool,
    expires_at: DateTime<Utc>,
}
#[derive(Deserialize)]
struct EmailSigninConfirm {
    challenge_id: Uuid,
    code: String,
}
#[derive(Serialize)]
struct EmailSigninResponse {
    challenge_id: Uuid,
    expires_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verification_code: Option<String>,
}
#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum LoginResponse {
    Authenticated(SessionResponse),
    MfaRequired {
        challenge_token: String,
        expires_at: DateTime<Utc>,
    },
}
#[derive(Deserialize)]
struct MfaChallengeVerifyRequest {
    challenge_token: String,
    code: String,
}
#[derive(Deserialize)]
struct TotpEnrollmentVerifyRequest {
    enrollment_id: Uuid,
    code: String,
}
#[derive(Deserialize)]
struct TotpDisableRequest {
    password: String,
    code: String,
}
#[derive(Deserialize)]
struct RecoveryCodeRotateRequest {
    password: String,
    code: String,
}
#[derive(Serialize)]
struct TotpEnrollmentStartResponse {
    enrollment_id: Uuid,
    secret: String,
    otpauth_uri: String,
    expires_at: DateTime<Utc>,
}
#[derive(Serialize)]
struct RecoveryCodesResponse {
    recovery_codes: Vec<String>,
}
#[derive(Serialize)]
struct MfaStatusResponse {
    enabled: bool,
}
#[derive(Deserialize)]
struct PasswordResetRequest {
    email: String,
}
#[derive(Serialize)]
struct PasswordResetRequestResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    password_reset_token: Option<String>,
}
#[derive(Deserialize)]
struct PasswordResetConfirmRequest {
    token: String,
    password: String,
}
#[derive(Deserialize)]
struct EnrollTrustedClientRequest {
    password: String,
    label: String,
}
#[derive(Deserialize)]
struct TrustedClientLoginRequest {
    client_id: Uuid,
    client_token: String,
}
#[derive(Serialize)]
struct TrustedClientEnrollmentResponse {
    client: TrustedSigninClient,
    /// Returned exactly once to the enrolling, authenticated caller. Its plaintext
    /// is not persisted or audited.
    client_token: String,
}
#[derive(Serialize)]
struct SessionResponse {
    access_token: String,
    account_id: Uuid,
    expires_at: DateTime<Utc>,
}
#[derive(Deserialize)]
struct RegisterDeviceRequest {
    device_id: String,
    install_proof: String,
    display_name: Option<String>,
    #[serde(default)]
    form_factor: Option<String>,
    #[serde(default)]
    platform: Option<String>,
}
#[derive(Deserialize)]
struct PresenceRequest {
    online: bool,
    /// Optional resolved device name used to heal legacy generic names like `localhost`.
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    platform: Option<String>,
}

/// 归一化设备上报的操作系统标识，只接受白名单枚举，避免任意字符串写入数据库。
fn normalize_device_platform(value: Option<&str>) -> Option<&'static str> {
    let raw = value?.trim().to_ascii_lowercase();
    match raw.as_str() {
        "windows" | "win32" | "win" => Some("windows"),
        "macos" | "darwin" | "osx" | "mac" => Some("macos"),
        "linux" => Some("linux"),
        "android" => Some("android"),
        "ios" => Some("ios"),
        _ => None,
    }
}
#[derive(Deserialize)]
struct PublishEndpointRequest {
    receiver_connection_id: Option<Uuid>,
    #[serde(default)]
    candidates: Vec<String>,
    #[serde(default)]
    candidate: Option<String>,
    certificate_der_b64: String,
    certificate_fingerprint: String,
    expires_at: DateTime<Utc>,
    #[serde(default)]
    relay_candidate: Option<String>,
    #[serde(default)]
    relay_node_id: Option<Uuid>,
    #[serde(default)]
    relay_route: Option<String>,
    #[serde(default)]
    turn_candidate: Option<String>,
    /// Native-only marker set after a STUN Binding response was received on
    /// the socket represented by the published candidates.
    #[serde(default)]
    allow_public_candidates: bool,
}
#[derive(Serialize)]
struct PublishEndpointResponse {
    relay_registration: Option<String>,
}
#[derive(Deserialize)]
struct DiscoverEndpointRequest {
    session_grant: String,
    capability: String,
    nonce: String,
    #[serde(default)]
    approval_mode: ApprovalMode,
}
#[derive(Deserialize)]
struct RefreshDirectEndpointRequest {
    capability: String,
    nonce: String,
    /// 发起端当前正在承载 QUIC 流量的既有/排空（draining）中继路由，用于原地续期令牌。
    #[serde(default)]
    active_relay_route: Option<String>,
}
/// Authenticated, advisory-only direct endpoint preflight. The exact
/// single-use artifact is verified without changing its state.
#[derive(Deserialize)]
struct EndpointReadinessRequest {
    session_grant: String,
    capability: String,
    nonce: String,
}
#[derive(Serialize)]
struct EndpointReadinessResponse {
    state: &'static str,
}
#[derive(Deserialize)]
struct DirectOfferAck {
    #[serde(rename = "type")]
    kind: String,
    direct_session_id: Uuid,
    consent_receipt: String,
}
#[derive(Deserialize)]
struct TurnCredentialRequest {
    session_grant: String,
    device_id: String,
    capability: String,
    nonce: String,
}
#[derive(Serialize)]
struct TurnCredentialResponse {
    urls: Vec<String>,
    username: String,
    credential: String,
    expires_at: DateTime<Utc>,
}
#[derive(Deserialize)]
struct CreateTemporaryAccessRequest {
    #[serde(default)]
    credential: Option<String>,
    kind: String,
    purpose: String,
    capabilities: Vec<String>,
    #[serde(default)]
    until_revoked: bool,
    expires_at: Option<DateTime<Utc>>,
    max_uses: Option<i32>,
}
#[derive(Serialize)]
struct TemporaryAccess {
    id: Uuid,
    device_id: String,
    kind: String,
    purpose: String,
    capabilities: Value,
    expires_at: DateTime<Utc>,
    max_uses: i32,
    until_revoked: bool,
    uses: i32,
    revoked_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}
#[derive(Serialize)]
struct TemporaryAccessCreated {
    access: TemporaryAccess,
    /// Returned only from creation. It is not stored, audited, or returned by
    /// list/verify/revoke endpoints.
    credential: String,
}
#[derive(Serialize)]
struct DeviceInvitationCreated {
    #[serde(flatten)]
    invitation: TemporaryAccessCreated,
    // Callers may rely on this server not treating explicit requests as implicit owner control.
    supports_explicit_target_confirmation: bool,
}
#[derive(Deserialize)]
struct VerifyTemporaryAccessRequest {
    device_id: String,
    credential: String,
    capability: String,
}
#[derive(Deserialize)]
struct TemporaryDirectConnectionRequest {
    #[serde(default)]
    credential_kind: Option<String>,
    #[serde(default)]
    requested_tool: Option<String>,
    #[serde(default)]
    require_same_account: bool,
    #[serde(default)]
    supports_finite_session_expiry: bool,
    device_id: String,
    credential: String,
    capability: String,
    nonce: String,
}
#[derive(Deserialize)]
struct DeviceInvitationRequest {
    device_id: String,
}
#[derive(Deserialize)]
struct RefreshTemporaryEndpointRequest {
    device_id: String,
    direct_session_id: Uuid,
    credential: String,
    capability: String,
    nonce: String,
    #[serde(default)]
    supports_finite_session_expiry: bool,
    /// 发起端当前正在承载 QUIC 流量的既有/排空（draining）中继路由，用于原地续期令牌。
    #[serde(default)]
    active_relay_route: Option<String>,
}
#[derive(Deserialize)]
struct TemporaryTurnCredentialRequest {
    device_id: String,
    direct_session_id: Uuid,
    credential: String,
    capability: String,
    nonce: String,
}
#[derive(Serialize)]
struct VerifyTemporaryAccessResponse {
    access_id: Uuid,
    capability: String,
    until_revoked: bool,
    remaining_uses: i32,
    expires_at: DateTime<Utc>,
}
struct TemporaryAccessCandidate {
    id: Uuid,
    verifier: String,
    capabilities: Value,
    expires_at: Option<DateTime<Utc>>,
    max_uses: Option<i32>,
    uses: i32,
    reserved_uses: i32,
    kind: String,
    issuer_installation_epoch: Option<i64>,
}

impl<'r> FromRow<'r, PgRow> for TemporaryAccessCandidate {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            verifier: row.try_get("verifier")?,
            capabilities: row.try_get("capabilities")?,
            expires_at: row.try_get("expires_at")?,
            max_uses: row.try_get("max_uses")?,
            uses: row.try_get("uses")?,
            reserved_uses: row.try_get("reserved_uses")?,
            kind: row.try_get("kind")?,
            issuer_installation_epoch: row.try_get("issuer_installation_epoch")?,
        })
    }
}

impl TemporaryAccessCandidate {
    fn matches(&self, capability: &str, credential: &str) -> bool {
        self.max_uses
            .is_none_or(|limit| self.uses + self.reserved_uses < limit)
            && self.capabilities.as_array().is_some_and(|values| {
                values
                    .iter()
                    .any(|value| value.as_str() == Some(capability))
            })
            && verify_secret(credential, &self.verifier)
    }
}
#[derive(Serialize)]
struct DeviceEndpointAdvertisement {
    #[serde(skip_serializing_if = "Option::is_none")]
    session_expires_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential_kind: Option<String>,
    direct_session_id: Uuid,
    /// Durable access-grant ID or temporary-access ID used by the exact
    /// direct-session binding.  It is an identifier, never a bearer secret.
    authorization_id: Uuid,
    /// First normalized candidate retained for pre-multi-candidate clients.
    candidate: String,
    candidates: Vec<String>,
    certificate_der_b64: String,
    certificate_fingerprint: String,
    expires_at: DateTime<Utc>,
    relay_candidate: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    relay_node_id: Option<Uuid>,
    relay_route: Option<String>,
    turn_candidate: Option<String>,
    relay_registration: Option<String>,
    /// 仅在端点刷新请求携带 `active_relay_route` 时返回，用于在不打断现网连接的前提下原地续期正在使用的中继路由。
    #[serde(skip_serializing_if = "Option::is_none")]
    active_relay_registration: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    relay_websocket_url: Option<String>,
}
#[derive(Deserialize)]
struct ClaimRequest {
    // Retained solely for wire compatibility with pre-0006 desktop clients.
    // It is intentionally not authorization evidence.
    #[serde(default, rename = "local_confirmation")]
    _local_confirmation: bool,
    install_proof: Option<String>,
}
#[derive(Deserialize)]
struct TransferRequest {
    target_account_id: Uuid,
    expires_at: DateTime<Utc>,
}
#[derive(Deserialize)]
struct TransferAcceptRequest {
    /// A local endpoint confirmation is represented by a
    /// device-authenticated confirmation record.  Until that exists, proof
    /// possession is the explicit strong proof accepted by the API.
    install_proof: String,
}
#[derive(Deserialize)]
struct AuditorRequest {
    account_id: Uuid,
}
#[derive(Deserialize)]
struct CreateGrantRequest {
    subject_account_id: Uuid,
    capabilities: Vec<String>,
    #[serde(default)]
    starts_at: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
    max_uses: Option<i32>,
    requires_local_confirmation: bool,
}
#[derive(Deserialize)]
struct CreateContactInvitationRequest {
    invitee_account_id: Uuid,
    expires_at: DateTime<Utc>,
}
#[derive(Deserialize)]
struct ContactAccountRequest {
    account_id: Uuid,
}
#[derive(Deserialize)]
struct UpdateContactRequest {
    // An explicit null clears the field, while an omitted field leaves it unchanged.
    note: Option<Option<String>>,
    group_name: Option<Option<String>>,
}
#[derive(Deserialize)]
struct IssueSessionGrantRequest {
    grant_id: Uuid,
    device_id: String,
    capability: String,
    // A subject-side JSON boolean is not endpoint-native consent. Retain the
    // field solely for wire compatibility while endpoint-signed consent is
    // implemented; confirmation-required grants fail closed meanwhile.
    #[serde(default, rename = "local_confirmation")]
    _local_confirmation: bool,
    nonce: String,
}
#[derive(Serialize)]
struct IssueSessionGrantResponse {
    /// This is an opaque, high-entropy bearer artifact.  Its plaintext is
    /// deliberately never persisted or written to an audit event.
    session_grant: String,
    expires_at: DateTime<Utc>,
}
#[derive(Deserialize)]
struct ConsumeSessionGrantRequest {
    session_grant: String,
    device_id: String,
    capability: String,
    nonce: String,
}
#[derive(Serialize)]
struct Grant {
    id: Uuid,
    issuer_account_id: Uuid,
    subject_account_id: Uuid,
    device_id: String,
    capabilities: Value,
    requires_local_confirmation: bool,
    starts_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    max_uses: Option<i32>,
    uses: i32,
    revoked_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}
#[derive(Serialize)]
struct AuditEvent {
    id: Uuid,
    actor_account_id: Option<Uuid>,
    device_id: Option<String>,
    kind: String,
    detail: Value,
    occurred_at: DateTime<Utc>,
}
#[derive(Serialize)]
struct ContactInvitation {
    id: Uuid,
    inviter_account_id: Uuid,
    invitee_account_id: Uuid,
    status: String,
    expires_at: DateTime<Utc>,
    accepted_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}
#[derive(Serialize)]
struct Contact {
    account_id: Uuid,
    contact_account_id: Uuid,
    note: String,
    group_name: String,
    created_at: DateTime<Utc>,
}
#[derive(Serialize)]
struct OwnedDevice {
    id: String,
    form_factor: String,
    platform: Option<String>,
    receiver_policy_version: Option<i32>,
    allowed_owner_scopes: Vec<String>,
    receiver_readiness: String,
    /// Advisory rendezvous liveness, independent of the lifecycle status.
    online: bool,
    /// A new connection also needs a live endpoint after signaling reconnects.
    connection_ready: bool,
    display_name: String,
    status: String,
    last_seen_at: Option<DateTime<Utc>>,
    claimed_at: Option<DateTime<Utc>>,
}
#[derive(Serialize)]
struct DeviceTransfer {
    id: Uuid,
    device_id: String,
    from_account_id: Uuid,
    to_account_id: Uuid,
    status: String,
    expires_at: DateTime<Utc>,
    completed_at: Option<DateTime<Utc>>,
    cancelled_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}
#[derive(Serialize)]
struct TrustedSigninClient {
    id: Uuid,
    label: String,
    last_used_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl<'r> FromRow<'r, PgRow> for DeviceEndpointAdvertisement {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            direct_session_id: row.try_get("direct_session_id")?,
            authorization_id: row.try_get("authorization_id")?,
            credential_kind: None,
            session_expires_at: None,
            candidate: row.try_get("candidate")?,
            candidates: row.try_get("candidates")?,
            certificate_der_b64: row.try_get("certificate_der_b64")?,
            certificate_fingerprint: row.try_get("certificate_fingerprint")?,
            expires_at: row.try_get("expires_at")?,
            relay_candidate: row.try_get("relay_candidate")?,
            relay_node_id: row.try_get("relay_node_id")?,
            relay_route: row.try_get("relay_route")?,
            turn_candidate: row.try_get("turn_candidate")?,
            relay_registration: None,
            active_relay_registration: None,
            relay_websocket_url: None,
        })
    }
}

async fn decorate_endpoint(
    state: &AppState,
    endpoint: &mut DeviceEndpointAdvertisement,
) -> ApiResult<()> {
    relay_registry::decorate(state, endpoint).await
}

impl<'r> FromRow<'r, PgRow> for Grant {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            issuer_account_id: row.try_get("issuer_account_id")?,
            subject_account_id: row.try_get("subject_account_id")?,
            device_id: row.try_get("device_id")?,
            capabilities: row.try_get("capabilities")?,
            requires_local_confirmation: row.try_get("requires_local_confirmation")?,
            starts_at: row.try_get("starts_at")?,
            expires_at: row.try_get("expires_at")?,
            max_uses: row.try_get("max_uses")?,
            uses: row.try_get("uses")?,
            revoked_at: row.try_get("revoked_at")?,
            created_at: row.try_get("created_at")?,
        })
    }
}

impl<'r> FromRow<'r, PgRow> for AuditEvent {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            actor_account_id: row.try_get("actor_account_id")?,
            device_id: row.try_get("device_id")?,
            kind: row.try_get("kind")?,
            detail: row.try_get("detail")?,
            occurred_at: row.try_get("occurred_at")?,
        })
    }
}

impl<'r> FromRow<'r, PgRow> for ContactInvitation {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            inviter_account_id: row.try_get("inviter_account_id")?,
            invitee_account_id: row.try_get("invitee_account_id")?,
            status: row.try_get("status")?,
            expires_at: row.try_get("expires_at")?,
            accepted_at: row.try_get("accepted_at")?,
            created_at: row.try_get("created_at")?,
        })
    }
}

impl<'r> FromRow<'r, PgRow> for Contact {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            account_id: row.try_get("account_id")?,
            contact_account_id: row.try_get("contact_account_id")?,
            note: row.try_get("note")?,
            group_name: row.try_get("group_name")?,
            created_at: row.try_get("created_at")?,
        })
    }
}

impl<'r> FromRow<'r, PgRow> for OwnedDevice {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            online: row.try_get("online")?,
            connection_ready: row.try_get("connection_ready")?,
            form_factor: row.try_get("form_factor")?,
            platform: row.try_get("platform")?,
            receiver_policy_version: row.try_get("receiver_policy_version")?,
            allowed_owner_scopes: row.try_get("allowed_owner_scopes")?,
            receiver_readiness: row.try_get("receiver_readiness")?,
            display_name: row.try_get("display_name")?,
            status: row.try_get("status")?,
            last_seen_at: row.try_get("last_seen_at")?,
            claimed_at: row.try_get("claimed_at")?,
        })
    }
}

impl<'r> FromRow<'r, PgRow> for DeviceTransfer {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            device_id: row.try_get("device_id")?,
            from_account_id: row.try_get("from_account_id")?,
            to_account_id: row.try_get("to_account_id")?,
            status: row.try_get("status")?,
            expires_at: row.try_get("expires_at")?,
            completed_at: row.try_get("completed_at")?,
            cancelled_at: row.try_get("cancelled_at")?,
            created_at: row.try_get("created_at")?,
        })
    }
}

impl<'r> FromRow<'r, PgRow> for TrustedSigninClient {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            label: row.try_get("label")?,
            last_used_at: row.try_get("last_used_at")?,
            revoked_at: row.try_get("revoked_at")?,
            created_at: row.try_get("created_at")?,
        })
    }
}

impl<'r> FromRow<'r, PgRow> for TemporaryAccess {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        let expiry: Option<DateTime<Utc>> = row.try_get("expires_at")?;
        let limit: Option<i32> = row.try_get("max_uses")?;
        Ok(Self {
            id: row.try_get("id")?,
            device_id: row.try_get("device_id")?,
            kind: row.try_get("kind")?,
            purpose: row.try_get("purpose")?,
            capabilities: row.try_get("capabilities")?,
            until_revoked: expiry.is_none(),
            expires_at: v1_credential_expiry(expiry),
            max_uses: limit.unwrap_or(i32::MAX),
            uses: row.try_get("uses")?,
            revoked_at: row.try_get("revoked_at")?,
            created_at: row.try_get("created_at")?,
        })
    }
}

async fn opaque_relay_websocket(
    State(state): State<AppState>,
    ConnectInfo(source): ConnectInfo<SocketAddr>,
    upgrade: WebSocketUpgrade,
) -> Response {
    let Some(relay) = state.relay_websocket else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(permit) = relay.admit(source.ip()) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    upgrade
        .max_frame_size(64 * 1024)
        .max_message_size(64 * 1024)
        .on_upgrade(move |socket| relay.serve(socket, permit))
}

fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/readyz", get(readiness))
        .merge(relay_registry::routes())
        .merge(device_enrollment::routes())
        .merge(cli_oauth::routes())
        .route("/v1/relay/ws", get(opaque_relay_websocket))
        .route("/v1/auth/register", post(register))
        .route("/v1/auth/verify", post(verify_email))
        .route("/v1/auth/login", post(login))
        .route("/v1/auth/email-code", post(request_email_signin))
        .route("/v1/auth/email-code/confirm", post(confirm_email_signin))
        .route("/v1/auth/me", get(account_profile))
        .route("/v1/me/primary-device/status", post(primary_device::status))
        .route("/v1/me/primary-device/recovery-code", post(primary_device::send_recovery_code))
        .route("/v1/me/primary-device/set", post(primary_device::set))
        .route(
            "/v1/me/primary-device/requests/:id/decision",
            post(primary_device::decision),
        )
        .route("/v1/device-control/requests", post(primary_device::request))
        .route(
            "/v1/device-control/requests/status",
            post(primary_device::request_status),
        )
        .route("/v1/auth/password/initial", post(set_initial_password))
        .route("/v1/auth/mfa/challenge/verify", post(verify_mfa_challenge))
        .route("/v1/auth/mfa", get(mfa_status))
        .route("/v1/auth/mfa/totp/enroll", post(start_totp_enrollment))
        .route("/v1/auth/mfa/totp/verify", post(verify_totp_enrollment))
        .route("/v1/auth/mfa/totp/disable", post(disable_totp))
        .route(
            "/v1/auth/mfa/recovery-codes/rotate",
            post(rotate_recovery_codes),
        )
        .route("/v1/auth/logout", post(logout))
        .route("/v1/auth/password-reset", post(request_password_reset))
        .route(
            "/v1/auth/password-reset/confirm",
            post(confirm_password_reset),
        )
        .route(
            "/v1/auth/trusted-clients",
            post(enroll_trusted_client).get(list_trusted_clients),
        )
        .route("/v1/auth/trusted-clients/login", post(trusted_client_login))
        .route(
            "/v1/auth/trusted-clients/:id/revoke",
            post(revoke_trusted_client),
        )
        .route("/v1/devices/register", post(register_device))
        .route("/v1/devices/mine", get(list_owned_devices))
        .route(
            "/v1/virtual-lans",
            post(virtual_lan::create).get(virtual_lan::list),
        )
        .route(
            "/v1/virtual-lans/:id",
            axum::routing::delete(virtual_lan::delete),
        )
        .route(
            "/v1/virtual-lans/:id/invitations",
            post(virtual_lan::invite),
        )
        .route("/v1/virtual-lans/:id/accept", post(virtual_lan::accept))
        .route(
            "/v1/virtual-lans/:id/devices",
            post(virtual_lan::join_device),
        )
        .route(
            "/v1/virtual-lans/:id/devices/:device_id",
            axum::routing::delete(virtual_lan::leave_device),
        )
        .route(
            "/v1/virtual-lans/:id/members/:account_id",
            axum::routing::delete(virtual_lan::remove_member),
        )
        .route("/v1/virtual-lans/:id/peers", get(virtual_lan::peers))
        .route("/v1/virtual-lans/:id/tunnel", get(virtual_lan::tunnel))
        .route("/v1/virtual-lans/:id/control", get(virtual_lan::control))
        .route(
            "/v1/virtual-lans/:id/turn-credentials",
            post(virtual_lan::turn_credentials),
        )
        .route("/v1/devices/:id/presence", post(update_presence))
        .route(
            "/v1/devices/:id/endpoint",
            post(publish_endpoint).delete(delete_endpoint),
        )
        .route(
            "/v1/devices/:id/endpoint/readiness",
            post(endpoint_readiness),
        )
        .route("/v1/devices/:id/endpoint/discover", post(discover_endpoint))
        .route(
            "/v1/direct-sessions/:id/endpoint/refresh",
            post(refresh_direct_endpoint),
        )
        .route("/v1/devices/:id/claim", post(claim_device))
        .route("/v1/devices/:id/transfer", post(request_transfer))
        .route("/v1/devices/:id/transfer/cancel", post(cancel_transfer))
        .route("/v1/device-transfers", get(list_transfers))
        .route("/v1/device-transfers/:id/accept", post(accept_transfer))
        .route("/v1/devices/:id", axum::routing::delete(delete_device))
        .route("/v1/devices/:id/session", post(bind_device_session))
        .route("/v1/devices/:id/unbind", post(unbind_device))
        .route("/v1/devices/:id/isolate", post(isolate_device))
        .route("/v1/devices/:id/retire", post(retire_device))
        .route(
            "/v1/devices/:id/temporary-access",
            post(create_temporary_access).get(list_temporary_access),
        )
        .route(
            "/v1/devices/:id/temporary-access/:access_id/revoke",
            post(revoke_temporary_access),
        )
        .route("/v1/devices/:id/auditors", post(grant_auditor))
        .route("/v1/devices/:id/auditors/:account_id", post(revoke_auditor))
        .route(
            "/v1/devices/:id/grants",
            post(create_grant).get(list_grants),
        )
        .route("/v1/grants/:id/revoke", post(revoke_grant))
        .route(
            "/v1/direct-sessions/:id/revoke",
            post(revoke_direct_session),
        )
        .route("/v1/grants/shared-with-me", get(list_grants_shared_with_me))
        .route("/v1/grants/shared-by-me", get(list_grants_shared_by_me))
        .route(
            "/v1/contacts/invitations",
            post(create_contact_invitation).get(list_contact_invitations),
        )
        .route(
            "/v1/contacts/invitations/:id/accept",
            post(accept_contact_invitation),
        )
        .route("/v1/contacts/block", post(block_contact))
        .route("/v1/contacts/unblock", post(unblock_contact))
        .route("/v1/contacts", get(list_contacts))
        .route("/v1/contacts/:account_id", patch(update_contact))
        .route("/v1/session-grants", post(issue_session_grant))
        .route("/v1/session-grants/consume", post(consume_session_grant))
        .route("/v1/device-invitations", post(create_device_invitation))
        .route("/v1/temporary-access/verify", post(verify_temporary_access))
        .route(
            "/v1/temporary-access/connect",
            post(connect_temporary_access),
        )
        .route(
            "/v1/temporary-access/turn/credentials",
            post(issue_temporary_turn_credentials),
        )
        .route(
            "/v1/temporary-access/disconnect",
            post(disconnect_temporary_access),
        )
        .route(
            "/v1/temporary-access/endpoint/refresh",
            post(refresh_temporary_endpoint),
        )
        .route("/v1/turn/credentials", post(issue_turn_credentials))
        .route(
            "/v1/devices/:id/turn/credentials",
            post(issue_device_turn_credentials),
        )
        // MagicDNS SSH access tokens, account-wide inventory, & clientless WebSSH endpoints
        .route("/v1/ssh-tokens", get(mdns_ssh::list_account_tokens))
        .route(
            "/v1/devices/:id/ssh-tokens",
            post(mdns_ssh::create_token).get(mdns_ssh::list_tokens),
        )
        .route(
            "/v1/devices/:id/ssh-tokens/:token_id",
            patch(mdns_ssh::update_token_label),
        )
        .route(
            "/v1/devices/:id/ssh-tokens/:token_id/revoke",
            post(mdns_ssh::revoke_token),
        )
        .route("/v1/mdns-ssh/connect", post(mdns_ssh::connect_native_ssh))
        .route(
            "/v1/mdns-ssh/disconnect",
            post(mdns_ssh::disconnect_native_ssh),
        )
        .route("/v1/mdns-ssh/session-info", get(mdns_ssh::session_info))
        .route("/v1/mdns-ssh/ws", get(mdns_ssh::browser_ws))
        .route("/v1/mdns-ssh/agent-ws", get(mdns_ssh::agent_ws))
        .route(
            "/v1/internal/relay/ssh-gateway/admit",
            post(mdns_ssh::relay_admit_ssh_gateway),
        )
        .route(
            "/v1/internal/relay/webssh/admit",
            post(mdns_ssh::relay_admit_webssh),
        )
        .route(
            "/v1/internal/relay/events-ws",
            get(mdns_ssh::relay_events_ws),
        )
        .route("/v1/rendezvous/ws", get(rendezvous_ws))
        .route("/v1/audit", get(list_audit))
        .layer(TraceLayer::new_for_http())
        // Keep the pairing token out of request URI tracing.
        .route(
            "/ws/orca",
            get(orca_bridge::endpoint).layer(axum::Extension(state.orca_hub.clone())),
        )
        .layer(axum::middleware::from_fn(request_id_middleware))
        .with_state(state)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AppEnvironment {
    Development,
    Staging,
    Production,
}

impl AppEnvironment {
    fn parse(value: &str) -> Result<Self, &'static str> {
        match value {
            "development" => Ok(Self::Development),
            "staging" => Ok(Self::Staging),
            "production" => Ok(Self::Production),
            _ => Err("APP_ENV must be development, staging, or production"),
        }
    }
}

struct RuntimeConfig {
    bind: SocketAddr,
    device_enrollment_origin: String,
    relay_bind: Option<SocketAddr>,
    relay_registry: relay_registry::Config,
    relay_registration_key: Option<[u8; 32]>,
    relay_websocket_url: Option<String>,
    relay_ws_max_per_source: usize,
    ssh_gateway_bind: Option<SocketAddr>,
    ssh_gateway_host: String,
    ssh_gateway_port: u16,
    database_options: PgConnectOptions,
    session_ttl_hours: i64,
    mfa_secret_encryption_key: Option<[u8; 32]>,
    verification_delivery: VerificationDelivery,
    password_reset_delivery: PasswordResetDelivery,
    turn: Option<TurnConfig>,
    cloudflare_dns: Option<cloudflare_dns::CloudflareDnsClient>,
}

impl RuntimeConfig {
    fn from_process_environment() -> Result<Self, &'static str> {
        // Existing process environment takes precedence over local .env values.
        // Mail credentials are loaded only by the backend, never by the webview.
        // Development token tests must not pick up mail credentials from a
        // developer's checkout unless loading that file is explicitly requested.
        let expose_tokens = env::var("AIXNN_DEV_EXPOSE_VERIFICATION_TOKEN").as_deref()
            == Ok("true")
            || env::var("AIXNN_DEV_EXPOSE_PASSWORD_RESET_TOKEN").as_deref() == Ok("true");
        let load_dotenv = match env::var("AIXNN_LOAD_DOTENV").as_deref() {
            Ok("true") => true,
            Ok("false") => false,
            _ => !expose_tokens,
        };
        if load_dotenv {
            match dotenvy::dotenv() {
                Ok(_) => {}
                Err(error) if error.not_found() => {}
                Err(_) => return Err("failed to load backend .env"),
            }
        }
        Self::from_values(|name| env::var(name).ok())
    }

    fn from_values<F>(value: F) -> Result<Self, &'static str>
    where
        F: Fn(&str) -> Option<String>,
    {
        let app_env = AppEnvironment::parse(&required_value(&value, "APP_ENV")?)?;
        let device_enrollment_origin = device_enrollment::canonical_origin(
            &value("AIXNN_DEVICE_ENROLLMENT_ORIGIN")
                .unwrap_or_else(|| device_enrollment::DEFAULT_ORIGIN.into()),
            app_env == AppEnvironment::Development,
        )?;
        let bind = required_value(&value, "CONTROL_PLANE_BIND")?
            .parse()
            .map_err(|_| "CONTROL_PLANE_BIND must be a valid socket address")?;
        let relay_bind = match value("AIXNN_OPAQUE_RELAY_BIND") {
            None => None,
            Some(raw) if raw.trim().is_empty() => {
                return Err("AIXNN_OPAQUE_RELAY_BIND must be a valid socket address")
            }
            Some(raw) => Some(
                raw.parse()
                    .map_err(|_| "AIXNN_OPAQUE_RELAY_BIND must be a valid socket address")?,
            ),
        };
        let relay_registry = relay_registry::Config::from_values(&value)?;
        let relay_registration_key = match relay_bind {
            Some(_) => Some(opaque_relay_registration_key(&value)?),
            None => None,
        };
        let relay_websocket_url = value("AIXNN_OPAQUE_RELAY_WEBSOCKET_URL")
            .map(|raw| validate_relay_websocket_url(&raw).map(|()| raw))
            .transpose()?;
        if relay_websocket_url.is_some() && relay_bind.is_none() {
            return Err("AIXNN_OPAQUE_RELAY_WEBSOCKET_URL requires AIXNN_OPAQUE_RELAY_BIND");
        }
        let relay_ws_max_per_source = match value("AIXNN_OPAQUE_RELAY_WS_MAX_PER_SOURCE") {
            None => 16,
            Some(raw) => raw
                .parse::<usize>()
                .ok()
                .filter(|limit| (1..=256).contains(limit))
                .ok_or("AIXNN_OPAQUE_RELAY_WS_MAX_PER_SOURCE must be between 1 and 256")?,
        };
        // 可选公网 TCP SSH 网关配置：允许未安装 aixnn 的 AI / 终端设备凭同一 MagicDNS token 直连；
        // 生产环境把数据面下沉到 Relay 节点后可设为 disabled 关闭控制面本地 2222 监听。
        let ssh_gateway_bind: Option<SocketAddr> = match value("AIXNN_SSH_GATEWAY_BIND") {
            None => None,
            Some(raw) if raw.trim().eq_ignore_ascii_case("disabled") => None,
            Some(raw) if raw.trim().is_empty() => {
                return Err("AIXNN_SSH_GATEWAY_BIND must be a valid socket address")
            }
            Some(raw) => Some(
                raw.parse::<SocketAddr>()
                    .map_err(|_| "AIXNN_SSH_GATEWAY_BIND must be a valid socket address")?,
            ),
        };
        let ssh_gateway_host = match value("AIXNN_SSH_GATEWAY_HOST") {
            None => format!(
                "ssh.{}",
                mdns_ssh::control_plane_domain(&device_enrollment_origin)
            ),
            Some(raw) => validate_ssh_gateway_host(&raw)?,
        };
        let ssh_gateway_port = match value("AIXNN_SSH_GATEWAY_PORT") {
            None => ssh_gateway_bind.map(|addr| addr.port()).unwrap_or(2222),
            Some(raw) => raw
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|port| *port >= 1)
                .ok_or("AIXNN_SSH_GATEWAY_PORT must be between 1 and 65535")?,
        };
        // PgBouncer（pool_mode=transaction）会在 DDL migration 之后继续复用旧的后端 PostgreSQL 连接，
        // 禁用 SQLx 协议级 prepared statement 缓存可避免 `SELECT *` 等查询触发
        // PostgreSQL `ERROR: cached plan must not change result type`。
        let database_options = PgConnectOptions::from_str(&required_value(&value, "DATABASE_URL")?)
            .map_err(|_| "DATABASE_URL must be a valid PostgreSQL URL")?
            .statement_cache_capacity(0);
        let session_ttl_hours = match value("SESSION_TTL_HOURS") {
            Some(hours) if hours.trim().is_empty() => {
                return Err("SESSION_TTL_HOURS must be a positive number of hours")
            }
            Some(hours) => hours
                .parse::<i64>()
                .map_err(|_| "SESSION_TTL_HOURS must be a positive number of hours")?,
            None => 24 * 30,
        };
        if !(1..=24 * 365).contains(&session_ttl_hours) {
            return Err("SESSION_TTL_HOURS must be between 1 and 8760 hours");
        }

        let mfa_secret_encryption_key = mfa_secret_encryption_key(&value)?;
        let verification_token_exposure =
            development_token_exposure_enabled(&value, "AIXNN_DEV_EXPOSE_VERIFICATION_TOKEN")?;
        let password_reset_token_exposure =
            development_token_exposure_enabled(&value, "AIXNN_DEV_EXPOSE_PASSWORD_RESET_TOKEN")?;
        enforce_production_listener_policy(
            app_env,
            bind,
            verification_token_exposure,
            password_reset_token_exposure,
        )?;
        enforce_production_database_tls(app_env, &database_options)?;

        let webhook_auth_secret = value(DELIVERY_WEBHOOK_AUTH_SECRET_ENV);
        let resend_delivery = resend_email_delivery(&value)?;
        let verification_delivery = VerificationDelivery::from_config(
            https_webhook_url(&value, "VERIFICATION_DELIVERY_WEBHOOK_URL")?,
            webhook_auth_secret.clone(),
            resend_delivery.clone(),
            app_env,
            verification_token_exposure,
        )?;
        let password_reset_delivery = PasswordResetDelivery::from_config(
            https_webhook_url(&value, "PASSWORD_RESET_DELIVERY_WEBHOOK_URL")?,
            webhook_auth_secret,
            resend_delivery,
            app_env,
            password_reset_token_exposure,
        )?;
        let turn = turn_config(&value)?;
        cloudflare_turn::validate_config(&value)?;
        let cloudflare_dns = cloudflare_dns::CloudflareDnsClient::from_values(&value)?;

        Ok(Self {
            bind,
            device_enrollment_origin,
            relay_bind,
            relay_registry,
            relay_registration_key,
            relay_websocket_url,
            relay_ws_max_per_source,
            ssh_gateway_bind,
            ssh_gateway_host,
            ssh_gateway_port,
            database_options,
            session_ttl_hours,
            mfa_secret_encryption_key,
            verification_delivery,
            password_reset_delivery,
            turn,
            cloudflare_dns,
        })
    }
}

fn required_value<F>(value: &F, name: &str) -> Result<String, &'static str>
where
    F: Fn(&str) -> Option<String>,
{
    match value(name) {
        Some(value) if !value.trim().is_empty() => Ok(value),
        _ => match name {
            "APP_ENV" => Err("APP_ENV is required"),
            "CONTROL_PLANE_BIND" => Err("CONTROL_PLANE_BIND is required"),
            "DATABASE_URL" => Err("DATABASE_URL is required"),
            _ => Err("required runtime configuration is missing"),
        },
    }
}

fn mfa_secret_encryption_key<F>(value: &F) -> Result<Option<[u8; 32]>, &'static str>
where
    F: Fn(&str) -> Option<String>,
{
    let Some(encoded) = value("MFA_SECRET_ENCRYPTION_KEY") else {
        return Ok(None);
    };
    if encoded.trim().is_empty() {
        return Ok(None);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| "MFA_SECRET_ENCRYPTION_KEY must be a URL-safe base64 32-byte key")?;
    Ok(Some(decoded.try_into().map_err(|_| {
        "MFA_SECRET_ENCRYPTION_KEY must be a URL-safe base64 32-byte key"
    })?))
}

fn validate_relay_websocket_url(raw: &str) -> Result<(), &'static str> {
    let url = reqwest::Url::parse(raw).map_err(|_| "invalid opaque relay WebSocket URL")?;
    let loopback = url.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    if !(url.scheme() == "wss" || (url.scheme() == "ws" && loopback))
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("opaque relay WebSocket URL must use wss (loopback ws allowed)");
    }
    Ok(())
}

pub(crate) fn validate_ssh_gateway_host(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains(':')
        || trimmed.contains(char::is_whitespace)
    {
        return Err("AIXNN_SSH_GATEWAY_HOST must be a bare hostname or IPv4 address");
    }
    Ok(trimmed)
}

fn opaque_relay_registration_key<F>(value: &F) -> Result<[u8; 32], &'static str>
where
    F: Fn(&str) -> Option<String>,
{
    let encoded = required_value(value, "AIXNN_OPAQUE_RELAY_REGISTRATION_KEY")?;
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| "AIXNN_OPAQUE_RELAY_REGISTRATION_KEY must be a URL-safe base64 32-byte key")?;
    decoded
        .try_into()
        .map_err(|_| "AIXNN_OPAQUE_RELAY_REGISTRATION_KEY must be a URL-safe base64 32-byte key")
}

fn development_token_exposure_enabled<F>(value: &F, name: &str) -> Result<bool, &'static str>
where
    F: Fn(&str) -> Option<String>,
{
    match value(name).as_deref() {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        _ => Err("development token exposure flags must be true or false"),
    }
}

fn https_webhook_url<F>(value: &F, name: &str) -> Result<Option<String>, &'static str>
where
    F: Fn(&str) -> Option<String>,
{
    let Some(url) = value(name) else {
        return Ok(None);
    };
    let parsed =
        reqwest::Url::parse(&url).map_err(|_| "delivery webhook URLs must be valid HTTPS URLs")?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err("delivery webhook URLs must be valid HTTPS URLs without credentials");
    }
    Ok(Some(url))
}

fn turn_config<F>(value: &F) -> Result<Option<TurnConfig>, &'static str>
where
    F: Fn(&str) -> Option<String>,
{
    match (
        value("AIXNN_TURN_HOST"),
        value("AIXNN_TURN_REALM"),
        value("AIXNN_TURN_SHARED_SECRET"),
    ) {
        (None, None, None) => Ok(None),
        (Some(host), Some(realm), Some(shared_secret))
            if !host.trim().is_empty() && !realm.trim().is_empty() && shared_secret.len() >= 32 =>
        {
            Ok(Some(TurnConfig {
                host,
                shared_secret,
            }))
        }
        _ => Err(
            "AIXNN_TURN_HOST, AIXNN_TURN_REALM, and AIXNN_TURN_SHARED_SECRET (at least 32 bytes) must be configured together",
        ),
    }
}

fn resend_email_delivery<F>(value: &F) -> Result<Option<ResendEmailDelivery>, &'static str>
where
    F: Fn(&str) -> Option<String>,
{
    match (value("RESEND_API_KEY"), value("RESEND_FROM_EMAIL")) {
        (None, None) => Ok(None),
        (Some(api_key), Some(from)) if !api_key.trim().is_empty() && !from.trim().is_empty() => {
            let domain = value("AIXNN_DOMAIN")
                .filter(|domain| !domain.trim().is_empty())
                .unwrap_or_else(|| "aixnn.com".to_owned());
            Ok(Some(ResendEmailDelivery {
                client: delivery_http_client()?,
                api_key,
                from,
                domain,
            }))
        }
        _ => Err("RESEND_API_KEY and RESEND_FROM_EMAIL must be configured together"),
    }
}

fn public_token_link(domain: &str, path: &str, token: &str) -> Result<String, ApiError> {
    let base = if domain.starts_with("https://") || domain.starts_with("http://") {
        domain.to_owned()
    } else {
        format!("https://{domain}")
    };
    let mut url = reqwest::Url::parse(&base).map_err(|_| ApiError::Internal)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(ApiError::Internal);
    }
    url.set_path(path);
    url.query_pairs_mut().clear().append_pair("token", token);
    Ok(url.to_string())
}

fn database_connection_is_local(options: &PgConnectOptions) -> bool {
    let host = options.get_host();
    let ip_literal = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);

    options.get_socket().is_some()
        || host.eq_ignore_ascii_case("localhost")
        || ip_literal
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

fn enforce_production_database_tls(
    app_env: AppEnvironment,
    options: &PgConnectOptions,
) -> Result<(), &'static str> {
    if app_env == AppEnvironment::Production
        && !database_connection_is_local(options)
        && !matches!(options.get_ssl_mode(), PgSslMode::VerifyFull)
    {
        return Err("production remote DATABASE_URL must use sslmode=verify-full");
    }
    Ok(())
}

fn enforce_production_listener_policy(
    app_env: AppEnvironment,
    bind: SocketAddr,
    verification_token_exposure: bool,
    password_reset_token_exposure: bool,
) -> Result<(), &'static str> {
    if app_env != AppEnvironment::Production {
        return Ok(());
    }
    if !bind.ip().is_loopback() {
        return Err("CONTROL_PLANE_BIND must be loopback in production");
    }
    if verification_token_exposure || password_reset_token_exposure {
        return Err("development token exposure is forbidden in production");
    }
    Ok(())
}

fn preflight_requested() -> Result<bool, &'static str> {
    match env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [] => Ok(false),
        [argument] if argument == "--check-config" => Ok(true),
        _ => Err("usage: aixnn-control-plane [--check-config]"),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let preflight = preflight_requested()?;
    let config = RuntimeConfig::from_process_environment()?;
    if preflight {
        tracing_message("runtime configuration valid");
        return Ok(());
    }

    let listener = tokio::net::TcpListener::bind(config.bind).await?;
    let db = PgPoolOptions::new()
        .max_connections(10)
        .connect_with(config.database_options)
        .await?;
    let migrator = sqlx::migrate::Migrator::new(std::path::Path::new("./migrations")).await?;
    migrator.run(&db).await?;
    let mfa_secret_encryption_key =
        load_or_create_runtime_key(&db, "mfa_secret_encryption_key", config.mfa_secret_encryption_key).await?;
    let mut relay_websocket = None;
    if let Some(relay_bind) = config.relay_bind {
        let relay = opaque_relay::OpaqueRelay::bind(
            relay_bind,
            config
                .relay_registration_key
                .expect("relay bind requires a registration key"),
        )
        .await?;
        tracing_message(&format!(
            "AIXNN opaque QUIC relay listening on {}",
            relay.local_addr()?
        ));
        relay_websocket = Some(
            relay
                .websocket_relay()?
                .with_source_limit(config.relay_ws_max_per_source),
        );
        relay.spawn();
    }
    let personal_relay_secret = load_or_create_runtime_key(&db, "personal_relay_secret", None).await?;
    let orca_hub = orca_bridge::Hub::new(personal_relay_secret);
    // Warm the in-memory revocation set before serving traffic so manually revoked
    // non-expiring Orca links stay rejected across control-plane restarts.
    let revoked_orca_ids: Vec<(Uuid,)> =
        sqlx::query_as::query_as("SELECT id FROM orca_links WHERE revoked_at IS NOT NULL AND (expires_at IS NULL OR expires_at > now())")
            .fetch_all(&db)
            .await?;
    orca_hub.sync_revocations(revoked_orca_ids.into_iter().map(|(id,)| id));
    let app_state = AppState {
        personal_relay_secret,
        orca_hub,
        cloudflare_dns: config.cloudflare_dns,
        db: db.clone(),
        device_enrollment_origin: config.device_enrollment_origin,
        session_ttl: Duration::hours(config.session_ttl_hours),
        mfa_secret_encryption_key,
        verification_delivery: config.verification_delivery,
        password_reset_delivery: config.password_reset_delivery,
        signaling: SignalingHub::default(),
        turn: config.turn,
        relay_registry: config.relay_registry,
        relay_registration_key: config.relay_registration_key,
        relay_websocket_url: config.relay_websocket_url,
        relay_websocket,
        virtual_lan_hub: virtual_lan::TunnelHub::default(),
        webssh_hub: mdns_ssh::WebSshHub::default(),
        relay_runtime: relay_registry::RelayRuntimeHub::default(),
        ssh_gateway_host: config.ssh_gateway_host,
        ssh_gateway_port: config.ssh_gateway_port,
        primary_proof_cache: primary_device::ProofCache::default(),
    };
    if let Some(ssh_bind) = config.ssh_gateway_bind {
        let host_key_seed = load_or_create_ssh_gateway_host_key(&db).await?;
        let gw_listener = tokio::net::TcpListener::bind(ssh_bind).await?;
        let gw_addr = gw_listener.local_addr()?;
        tracing_message(&format!(
            "AIXNN MagicDNS SSH gateway listening on {gw_addr}"
        ));
        let gw_state = app_state.clone();
        tokio::spawn(async move {
            ssh_gateway::run_ssh_gateway(gw_listener, host_key_seed, gw_state).await;
        });
    }
    tracing_message(&format!("AIXNN control plane listening on {}", config.bind));
    axum::serve(
        listener,
        router(app_state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

/// Persists a deterministic 32-byte Ed25519 host key seed in `runtime_secrets` so OpenSSH clients
/// connecting to the SSH gateway do not observe host-key rotation across backend restarts.
async fn load_or_create_ssh_gateway_host_key(
    db: &PgPool,
) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    const KEY_NAME: &str = "ssh_gateway_host_ed25519_key";

    if let Some(row) = sqlx::query::query("SELECT secret FROM runtime_secrets WHERE name = $1")
        .bind(KEY_NAME)
        .fetch_optional(db)
        .await?
    {
        let secret: Vec<u8> = row.try_get("secret")?;
        return secret.try_into().map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "stored SSH gateway host key must be exactly 32 bytes",
            )
            .into()
        });
    }

    let mut generated_seed = [0_u8; 32];
    OsRng.fill_bytes(&mut generated_seed);
    sqlx::query::query(
        "INSERT INTO runtime_secrets (name, secret) VALUES ($1, $2) ON CONFLICT (name) DO NOTHING",
    )
    .bind(KEY_NAME)
    .bind(generated_seed.as_slice())
    .execute(db)
    .await?;

    let row = sqlx::query::query("SELECT secret FROM runtime_secrets WHERE name = $1")
        .bind(KEY_NAME)
        .fetch_one(db)
        .await?;
    let secret: Vec<u8> = row.try_get("secret")?;
    secret.try_into().map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "stored SSH gateway host key must be exactly 32 bytes",
        )
        .into()
    })
}

async fn load_or_create_runtime_key(
    db: &PgPool,
    key_name: &str,
    configured_key: Option<[u8; 32]>,
) -> Result<[u8; 32], Box<dyn std::error::Error>> {

    if let Some(row) = sqlx::query::query("SELECT secret FROM runtime_secrets WHERE name = $1")
        .bind(key_name)
        .fetch_optional(db)
        .await?
    {
        let secret: Vec<u8> = row.try_get("secret")?;
        return secret.try_into().map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "stored runtime key must be exactly 32 bytes",
            )
            .into()
        });
    }

    let generated_key = configured_key.unwrap_or_else(|| {
        let mut key = [0_u8; 32];
        OsRng.fill_bytes(&mut key);
        key
    });
    sqlx::query::query(
        "INSERT INTO runtime_secrets (name, secret) VALUES ($1, $2) ON CONFLICT (name) DO NOTHING",
    )
    .bind(key_name)
    .bind(generated_key.as_slice())
    .execute(db)
    .await?;

    let row = sqlx::query::query("SELECT secret FROM runtime_secrets WHERE name = $1")
        .bind(key_name)
        .fetch_one(db)
        .await?;
    let secret: Vec<u8> = row.try_get("secret")?;
    secret.try_into().map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "stored runtime key must be exactly 32 bytes",
        )
        .into()
    })
}

fn tracing_message(message: &str) {
    eprintln!("{message}");
}
async fn health() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn readiness(State(state): State<AppState>) -> StatusCode {
    let probe = sqlx::query::query("SELECT 1").execute(&state.db);
    match tokio::time::timeout(std::time::Duration::from_secs(2), probe).await {
        Ok(Ok(_)) => StatusCode::NO_CONTENT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

async fn register(
    State(state): State<AppState>,
    Json(input): Json<RegisterRequest>,
) -> ApiResult<Json<RegisterResponse>> {
    let email = normalize_email(&input.email)?;
    rate_limit(
        &state.db,
        "account-register",
        &email,
        5,
        Duration::minutes(15),
    )
    .await?;
    let password = input.password.unwrap_or_else(opaque_token);
    validate_password(&password)?;
    let password_hash = hash_secret(&password)?;
    let id = Uuid::new_v4();
    let token = opaque_token();
    let expires_at = Utc::now() + Duration::hours(24);
    let mut transaction = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    // Retry pending registrations without overwriting an existing password.
    // The account row lock serializes concurrent retries for the same address.
    let account: Option<(Uuid,)> = sqlx::query_as::query_as(
        "INSERT INTO accounts (id,email,password_hash) VALUES ($1,$2,$3) ON CONFLICT (email) DO UPDATE SET email=EXCLUDED.email WHERE accounts.email_verified_at IS NULL RETURNING id",
    ).bind(id).bind(&email).bind(password_hash).fetch_optional(&mut *transaction).await.map_err(|_| ApiError::Internal)?;
    let (id,) = account.ok_or(ApiError::Conflict)?;
    sqlx::query::query("UPDATE email_verifications SET consumed_at=now() WHERE account_id=$1 AND consumed_at IS NULL")
        .bind(id).execute(&mut *transaction).await.map_err(|_| ApiError::Internal)?;
    sqlx::query::query(
        "INSERT INTO email_verifications (token_hash,account_id,expires_at) VALUES ($1,$2,$3)",
    )
    .bind(token_hash(&token))
    .bind(id)
    .bind(expires_at)
    .execute(&mut *transaction)
    .await
    .map_err(|_| ApiError::Internal)?;
    let dev_token = state
        .verification_delivery
        .deliver(&email, &token, expires_at)
        .await?;
    sqlx::query::query(
        "INSERT INTO audit_events(id,actor_account_id,kind,detail) VALUES($1,$2,$3,$4)",
    )
    .bind(Uuid::new_v4())
    .bind(id)
    .bind("account.registered")
    .bind(json!({"delivery": "configured"}))
    .execute(&mut *transaction)
    .await
    .map_err(|_| ApiError::Internal)?;
    transaction.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(Json(RegisterResponse {
        account_id: id,
        expires_at,
        verification_token: dev_token,
    }))
}

async fn verify_email(
    State(state): State<AppState>,
    Json(input): Json<VerifyRequest>,
) -> ApiResult<StatusCode> {
    if !is_opaque_token_shape(&input.token) {
        return Err(ApiError::BadRequest(
            "invalid or expired verification token",
        ));
    }
    if input.check_only {
        let valid: bool = sqlx::query_scalar::query_scalar("SELECT EXISTS(SELECT 1 FROM email_verifications WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at > now())")
            .bind(token_hash(&input.token)).fetch_one(&state.db).await.map_err(|_| ApiError::Internal)?;
        return if valid {
            Ok(StatusCode::NO_CONTENT)
        } else {
            Err(ApiError::BadRequest(
                "invalid or expired verification token",
            ))
        };
    }
    let password_hash = match input.password {
        Some(password) => {
            validate_password(&password)?;
            Some(hash_secret(&password)?)
        }
        None => None,
    };
    let mut transaction = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let account_id: Option<(Uuid,)> = sqlx::query_as::query_as("UPDATE email_verifications SET consumed_at=now() WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at > now() RETURNING account_id").bind(token_hash(&input.token)).fetch_optional(&mut *transaction).await.map_err(|_| ApiError::Internal)?;
    let (account_id,) = account_id.ok_or(ApiError::BadRequest(
        "invalid or expired verification token",
    ))?;
    sqlx::query::query(
        "UPDATE accounts SET email_verified_at=COALESCE(email_verified_at,now()), password_hash=COALESCE($2,password_hash), password_configured=CASE WHEN $2 IS NULL THEN password_configured ELSE true END WHERE id=$1",
    )
    .bind(account_id)
    .bind(password_hash)
    .execute(&mut *transaction)
    .await
    .map_err(|_| ApiError::Internal)?;
    audit_tx(
        &mut transaction,
        Some(account_id),
        None,
        "account.email_verified",
        json!({}),
    )
    .await?;
    transaction.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn login(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(input): Json<LoginRequest>,
) -> ApiResult<Json<LoginResponse>> {
    let email = normalize_email(&input.email)?;
    rate_limit(
        &state.db,
        "password-login",
        &email,
        10,
        Duration::minutes(15),
    )
    .await?;
    let row: Option<(Uuid, String, Option<DateTime<Utc>>)> = sqlx::query_as::query_as(
        "SELECT id,password_hash,email_verified_at FROM accounts WHERE email=$1",
    )
    .bind(email)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    let (account_id, password_hash, verified) = row.ok_or(ApiError::Unauthorized)?;
    if verified.is_none() || !verify_secret(&input.password, &password_hash) {
        return Err(ApiError::Unauthorized);
    }
    finish_signin(
        &state,
        account_id,
        signin_region::client_ip(peer.map(|p| p.0 .0), &headers),
    )
    .await
}

async fn finish_signin(
    state: &AppState,
    account_id: Uuid,
    ip: Option<IpAddr>,
) -> ApiResult<Json<LoginResponse>> {
    let enabled: Option<(Uuid,)> =
        sqlx::query_as::query_as("SELECT account_id FROM account_totp_mfa WHERE account_id=$1")
            .bind(account_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|_| ApiError::Internal)?;
    if enabled.is_some() {
        let region = signin_region::lookup(&state.db, ip).await;
        let trusted: (bool,) = sqlx::query_as::query_as("SELECT EXISTS(SELECT 1 FROM account_trusted_regions WHERE account_id=$1 AND region=$2 AND verified_at>now()-interval '30 days')")
            .bind(account_id).bind(&region).fetch_one(&state.db).await.map_err(|_| ApiError::Internal)?;
        if region.is_some() && trusted.0 {
            return Ok(Json(LoginResponse::Authenticated(
                issue_session(state, account_id).await?,
            )));
        }
        let challenge_token = opaque_token();
        let expires_at = Utc::now() + Duration::minutes(MFA_CHALLENGE_TTL_MINUTES);
        sqlx::query::query("UPDATE mfa_signin_challenges SET consumed_at=now() WHERE account_id=$1 AND consumed_at IS NULL")
            .bind(account_id).execute(&state.db).await.map_err(|_| ApiError::Internal)?;
        sqlx::query::query(
            "INSERT INTO mfa_signin_challenges(token_hash,account_id,expires_at,region) VALUES($1,$2,$3,$4)",
        )
        .bind(token_hash(&challenge_token))
        .bind(account_id)
        .bind(expires_at)
        .bind(region)
        .execute(&state.db)
        .await
        .map_err(|_| ApiError::Internal)?;
        audit(
            &state.db,
            Some(account_id),
            None,
            "account.mfa_challenge_issued",
            json!({}),
        )
        .await?;
        return Ok(Json(LoginResponse::MfaRequired {
            challenge_token,
            expires_at,
        }));
    }
    Ok(Json(LoginResponse::Authenticated(
        issue_session(state, account_id).await?,
    )))
}

async fn request_email_signin(
    State(state): State<AppState>,
    Json(input): Json<EmailSigninRequest>,
) -> ApiResult<Json<EmailSigninResponse>> {
    let email = normalize_email(&input.email)?;
    rate_limit(
        &state.db,
        "email-signin-send",
        &email,
        5,
        Duration::minutes(15),
    )
    .await?;
    let challenge_id = Uuid::new_v4();
    let code = format!("{:06}", OsRng.gen_range(0..1_000_000u32));
    let expires_at = Utc::now() + Duration::minutes(10);
    // Delivery does not query account existence and has the same response for all emails.
    let verification_code = state
        .verification_delivery
        .deliver_code(&email, &code, expires_at, CodePurpose::Signin)
        .await?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    // Serialize sends for an address, so only the newest issued challenge remains usable.
    sqlx::query::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(&email)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    sqlx::query::query("UPDATE email_signin_challenges SET consumed_at=now() WHERE email=$1 AND consumed_at IS NULL").bind(&email).execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    sqlx::query::query(
        "INSERT INTO email_signin_challenges(id,email,code_hash,expires_at) VALUES($1,$2,$3,$4)",
    )
    .bind(challenge_id)
    .bind(&email)
    .bind(token_hash(&format!("{challenge_id}:{code}")))
    .bind(expires_at)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(Json(EmailSigninResponse {
        challenge_id,
        expires_at,
        verification_code,
    }))
}

async fn confirm_email_signin(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(input): Json<EmailSigninConfirm>,
) -> ApiResult<Json<LoginResponse>> {
    if input.code.len() != 6 || !input.code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ApiError::BadRequest("enter a six-digit code"));
    }
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let row: Option<(String,String,i32)> = sqlx::query_as::query_as("SELECT email,code_hash,attempts FROM email_signin_challenges WHERE id=$1 AND consumed_at IS NULL AND expires_at>now() FOR UPDATE").bind(input.challenge_id).fetch_optional(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    let (email, hash, attempts) = row.ok_or(ApiError::Unauthorized)?;
    if attempts >= 5 {
        return Err(ApiError::Unauthorized);
    }
    let valid = hash == token_hash(&format!("{}:{}", input.challenge_id, input.code));
    sqlx::query::query("UPDATE email_signin_challenges SET attempts=attempts+1,consumed_at=CASE WHEN $2 OR attempts>=4 THEN now() ELSE NULL END WHERE id=$1").bind(input.challenge_id).bind(valid).execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    if !valid {
        tx.commit().await.map_err(|_| ApiError::Internal)?;
        return Err(ApiError::Unauthorized);
    }
    // Only verified mailbox possession may create/activate an account. Existing passwords remain unchanged.
    let password_hash = hash_secret(&opaque_token())?;
    let (account_id,): (Uuid,) = sqlx::query_as::query_as("INSERT INTO accounts(id,email,password_hash,email_verified_at,password_configured) VALUES($1,$2,$3,now(),false) ON CONFLICT(email) DO UPDATE SET email_verified_at=COALESCE(accounts.email_verified_at,now()) RETURNING id").bind(Uuid::new_v4()).bind(email).bind(password_hash).fetch_one(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    audit_tx(
        &mut tx,
        Some(account_id),
        None,
        "account.email_signin_verified",
        json!({}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    // Email sign-in must honor the same MFA gate as password sign-in.
    finish_signin(
        &state,
        account_id,
        signin_region::client_ip(peer.map(|p| p.0 .0), &headers),
    )
    .await
}

async fn verify_mfa_challenge(
    State(state): State<AppState>,
    Json(input): Json<MfaChallengeVerifyRequest>,
) -> ApiResult<Json<SessionResponse>> {
    if !is_opaque_token_shape(&input.challenge_token) {
        return Err(ApiError::Unauthorized);
    }
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let challenge_hash = token_hash(&input.challenge_token);
    let challenge: Option<(Uuid, i32, Option<String>)> = sqlx::query_as::query_as(
        "SELECT account_id,attempts,region FROM mfa_signin_challenges WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at>now() FOR UPDATE",
    )
    .bind(&challenge_hash)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let (account_id, challenge_attempts, region) = challenge.ok_or(ApiError::Unauthorized)?;
    if challenge_attempts >= 5 {
        match rate_limit_tx(
            &mut tx,
            "mfa-challenge",
            &account_id.to_string(),
            5,
            Duration::minutes(15),
        )
        .await
        {
            Ok(()) => {
                tx.commit().await.map_err(|_| ApiError::Internal)?;
                return Err(ApiError::Unauthorized);
            }
            Err(ApiError::RateLimited) => {
                tx.commit().await.map_err(|_| ApiError::Internal)?;
                return Err(ApiError::RateLimited);
            }
            Err(error) => return Err(error),
        }
    }
    let secret: (Vec<u8>,) = sqlx::query_as::query_as(
        "SELECT encrypted_secret FROM account_totp_mfa WHERE account_id=$1",
    )
    .bind(account_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| ApiError::Unauthorized)?;
    let valid = verify_totp_code(
        &decrypt_mfa_secret(&state.mfa_secret_encryption_key, &secret.0)?,
        &input.code,
    ) || consume_recovery_code(&mut tx, account_id, &input.code).await?;
    if !valid {
        sqlx::query::query(
            "UPDATE mfa_signin_challenges SET attempts=attempts+1 WHERE token_hash=$1",
        )
        .bind(&challenge_hash)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
        match rate_limit_tx(
            &mut tx,
            "mfa-challenge",
            &account_id.to_string(),
            5,
            Duration::minutes(15),
        )
        .await
        {
            Ok(()) => {
                tx.commit().await.map_err(|_| ApiError::Internal)?;
                return Err(ApiError::Unauthorized);
            }
            Err(ApiError::RateLimited) => {
                tx.commit().await.map_err(|_| ApiError::Internal)?;
                return Err(ApiError::RateLimited);
            }
            Err(error) => return Err(error),
        }
    }
    if let Some(region) = region {
        sqlx::query::query("INSERT INTO account_trusted_regions(account_id,region,verified_at) VALUES($1,$2,now()) ON CONFLICT(account_id,region) DO UPDATE SET verified_at=now()")
            .bind(account_id).bind(region).execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    }
    sqlx::query::query("UPDATE mfa_signin_challenges SET consumed_at=now() WHERE token_hash=$1")
        .bind(&challenge_hash)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    audit_tx(
        &mut tx,
        Some(account_id),
        None,
        "account.mfa_challenge_completed",
        json!({}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    issue_session(&state, account_id).await.map(Json)
}

async fn mfa_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<MfaStatusResponse>> {
    let account_id = authenticated_account(&state.db, &headers).await?;
    let enabled: Option<(Uuid,)> =
        sqlx::query_as::query_as("SELECT account_id FROM account_totp_mfa WHERE account_id=$1")
            .bind(account_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|_| ApiError::Internal)?;
    Ok(Json(MfaStatusResponse {
        enabled: enabled.is_some(),
    }))
}

async fn start_totp_enrollment(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<TotpEnrollmentStartResponse>> {
    let account_id = authenticated_account(&state.db, &headers).await?;
    let secret = totp_secret();
    let enrollment_id = Uuid::new_v4();
    let expires_at = Utc::now() + Duration::minutes(MFA_ENROLLMENT_TTL_MINUTES);
    sqlx::query::query("DELETE FROM pending_totp_enrollments WHERE account_id=$1")
        .bind(account_id)
        .execute(&state.db)
        .await
        .map_err(|_| ApiError::Internal)?;
    sqlx::query::query("INSERT INTO pending_totp_enrollments(id,account_id,encrypted_secret,expires_at) VALUES($1,$2,$3,$4)")
        .bind(enrollment_id).bind(account_id).bind(encrypt_mfa_secret(&state.mfa_secret_encryption_key, &secret)?).bind(expires_at)
        .execute(&state.db).await.map_err(|_| ApiError::Internal)?;
    let email: (String,) = sqlx::query_as::query_as("SELECT email FROM accounts WHERE id=$1")
        .bind(account_id)
        .fetch_one(&state.db)
        .await
        .map_err(|_| ApiError::Internal)?;
    let issuer = "aixnn";
    let label = format!("{issuer}:{}", email.0);
    let otpauth_uri = format!(
        "otpauth://totp/{}?secret={}&issuer={}&algorithm=SHA1&digits={}&period={}",
        url_encode(&label),
        secret,
        issuer,
        MFA_TOTP_DIGITS,
        MFA_TOTP_PERIOD_SECONDS
    );
    audit(
        &state.db,
        Some(account_id),
        None,
        "account.mfa_enrollment_started",
        json!({}),
    )
    .await?;
    Ok(Json(TotpEnrollmentStartResponse {
        enrollment_id,
        secret,
        otpauth_uri,
        expires_at,
    }))
}

async fn verify_totp_enrollment(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<TotpEnrollmentVerifyRequest>,
) -> ApiResult<Json<RecoveryCodesResponse>> {
    let account_id = authenticated_account(&state.db, &headers).await?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    sqlx::query::query("SELECT id FROM accounts WHERE id=$1 FOR NO KEY UPDATE")
        .bind(account_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    let pending: Option<(Vec<u8>,)> = sqlx::query_as::query_as("DELETE FROM pending_totp_enrollments WHERE id=$1 AND account_id=$2 AND expires_at>now() RETURNING encrypted_secret")
        .bind(input.enrollment_id).bind(account_id).fetch_optional(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    let (encrypted_secret,) =
        pending.ok_or(ApiError::BadRequest("invalid or expired TOTP enrollment"))?;
    if !verify_totp_code(
        &decrypt_mfa_secret(&state.mfa_secret_encryption_key, &encrypted_secret)?,
        &input.code,
    ) {
        return Err(ApiError::Unauthorized);
    }
    sqlx::query::query("DELETE FROM account_trusted_regions WHERE account_id=$1")
        .bind(account_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    sqlx::query::query("INSERT INTO account_totp_mfa(account_id,encrypted_secret) VALUES($1,$2) ON CONFLICT(account_id) DO UPDATE SET encrypted_secret=EXCLUDED.encrypted_secret,enabled_at=now()")
        .bind(account_id).bind(encrypted_secret).execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    let recovery_codes = replace_recovery_codes(&mut tx, account_id).await?;
    revoke_other_sessions(&mut tx, account_id, bearer(&headers)?).await?;
    audit_tx(
        &mut tx,
        Some(account_id),
        None,
        "account.mfa_enabled",
        json!({}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(Json(RecoveryCodesResponse { recovery_codes }))
}

async fn disable_totp(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<TotpDisableRequest>,
) -> ApiResult<StatusCode> {
    let account_id = authenticated_account(&state.db, &headers).await?;
    let password_hash: (String,) =
        sqlx::query_as::query_as("SELECT password_hash FROM accounts WHERE id=$1")
            .bind(account_id)
            .fetch_one(&state.db)
            .await
            .map_err(|_| ApiError::Internal)?;
    let encrypted: (Vec<u8>,) = sqlx::query_as::query_as(
        "SELECT encrypted_secret FROM account_totp_mfa WHERE account_id=$1",
    )
    .bind(account_id)
    .fetch_one(&state.db)
    .await
    .map_err(|_| ApiError::Unauthorized)?;
    if !verify_secret(&input.password, &password_hash.0)
        || !verify_totp_code(
            &decrypt_mfa_secret(&state.mfa_secret_encryption_key, &encrypted.0)?,
            &input.code,
        )
    {
        return Err(ApiError::Unauthorized);
    }
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    sqlx::query::query("SELECT id FROM accounts WHERE id=$1 FOR NO KEY UPDATE")
        .bind(account_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    sqlx::query::query("DELETE FROM account_trusted_regions WHERE account_id=$1")
        .bind(account_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    sqlx::query::query("DELETE FROM account_totp_mfa WHERE account_id=$1")
        .bind(account_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    sqlx::query::query("DELETE FROM mfa_recovery_codes WHERE account_id=$1")
        .bind(account_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    revoke_other_sessions(&mut tx, account_id, bearer(&headers)?).await?;
    audit_tx(
        &mut tx,
        Some(account_id),
        None,
        "account.mfa_disabled",
        json!({}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn rotate_recovery_codes(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<RecoveryCodeRotateRequest>,
) -> ApiResult<Json<RecoveryCodesResponse>> {
    let account_id = authenticated_account(&state.db, &headers).await?;
    let password_hash: (String,) =
        sqlx::query_as::query_as("SELECT password_hash FROM accounts WHERE id=$1")
            .bind(account_id)
            .fetch_one(&state.db)
            .await
            .map_err(|_| ApiError::Internal)?;
    if !verify_secret(&input.password, &password_hash.0) {
        return Err(ApiError::Unauthorized);
    }
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    if !consume_recovery_code(&mut tx, account_id, &input.code).await? {
        return Err(ApiError::Unauthorized);
    }
    let recovery_codes = replace_recovery_codes(&mut tx, account_id).await?;
    revoke_other_sessions(&mut tx, account_id, bearer(&headers)?).await?;
    audit_tx(
        &mut tx,
        Some(account_id),
        None,
        "account.mfa_recovery_codes_rotated",
        json!({}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(Json(RecoveryCodesResponse { recovery_codes }))
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<StatusCode> {
    let hash = token_hash(bearer(&headers)?);
    sqlx::query::query(
        "UPDATE sessions SET revoked_at=now() WHERE token_hash=$1 AND revoked_at IS NULL",
    )
    .bind(&hash)
    .execute(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Requests a reset without disclosing whether the address has an account.
/// Production delivery is HTTPS-only; plaintext artifacts are never stored.
async fn request_password_reset(
    State(state): State<AppState>,
    Json(input): Json<PasswordResetRequest>,
) -> ApiResult<Json<PasswordResetRequestResponse>> {
    let email = normalize_email(&input.email)?;
    rate_limit(
        &state.db,
        "password-reset",
        &email,
        5,
        Duration::minutes(15),
    )
    .await?;
    let account: Option<(Uuid,)> = sqlx::query_as::query_as(
        "SELECT id FROM accounts WHERE email=$1 AND email_verified_at IS NOT NULL",
    )
    .bind(&email)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    let Some((account_id,)) = account else {
        return Ok(Json(PasswordResetRequestResponse {
            password_reset_token: None,
        }));
    };
    let token = opaque_token();
    let expires_at = Utc::now() + Duration::minutes(15);
    // Deliver before recording a usable token: an unavailable delivery channel
    // must not leave an undiscoverable reset credential active.
    let dev_token = state
        .password_reset_delivery
        .deliver(&email, &token, expires_at)
        .await?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    // A new request invalidates every previous reset artifact for the account.
    sqlx::query::query(
        "UPDATE password_resets SET consumed_at=now() WHERE account_id=$1 AND consumed_at IS NULL",
    )
    .bind(account_id)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    sqlx::query::query(
        "INSERT INTO password_resets(token_hash,account_id,expires_at) VALUES($1,$2,$3)",
    )
    .bind(token_hash(&token))
    .bind(account_id)
    .bind(expires_at)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    audit_tx(
        &mut tx,
        Some(account_id),
        None,
        "account.password_reset_requested",
        json!({}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(Json(PasswordResetRequestResponse {
        password_reset_token: dev_token,
    }))
}

/// Atomically consumes a reset token, replaces the password hash, and revokes
/// every existing session (including trusted-client sessions).
async fn confirm_password_reset(
    State(state): State<AppState>,
    Json(input): Json<PasswordResetConfirmRequest>,
) -> ApiResult<StatusCode> {
    if !is_opaque_token_shape(&input.token) {
        return Err(ApiError::BadRequest(
            "invalid or expired password reset token",
        ));
    }
    validate_password(&input.password)?;
    let new_hash = hash_secret(&input.password)?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let account: Option<(Uuid,)> = sqlx::query_as::query_as(
        "UPDATE password_resets SET consumed_at=now() \
         WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at > now() RETURNING account_id",
    )
    .bind(token_hash(&input.token))
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let (account_id,) = account.ok_or(ApiError::BadRequest(
        "invalid or expired password reset token",
    ))?;
    sqlx::query::query("UPDATE accounts SET password_hash=$1,password_configured=true WHERE id=$2")
        .bind(new_hash)
        .bind(account_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    sqlx::query::query(
        "UPDATE sessions SET revoked_at=now() WHERE account_id=$1 AND revoked_at IS NULL",
    )
    .bind(account_id)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    // Do not leave another valid reset token after a successful reset.
    sqlx::query::query(
        "UPDATE password_resets SET consumed_at=now() WHERE account_id=$1 AND consumed_at IS NULL",
    )
    .bind(account_id)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    audit_tx(
        &mut tx,
        Some(account_id),
        None,
        "account.password_reset_completed",
        json!({}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Enrolling a trusted sign-in client requires current password confirmation;
/// this object is only an account-login credential and is not a device/grant.
async fn enroll_trusted_client(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<EnrollTrustedClientRequest>,
) -> ApiResult<(StatusCode, Json<TrustedClientEnrollmentResponse>)> {
    let account_id = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, account_id).await?;
    validate_trusted_client_label(&input.label)?;
    let password_hash: (String,) =
        sqlx::query_as::query_as("SELECT password_hash FROM accounts WHERE id=$1")
            .bind(account_id)
            .fetch_one(&state.db)
            .await
            .map_err(|_| ApiError::Internal)?;
    if !verify_secret(&input.password, &password_hash.0) {
        return Err(ApiError::Unauthorized);
    }
    let id = Uuid::new_v4();
    let token = opaque_token();
    let client: TrustedSigninClient = sqlx::query_as::query_as(
        "INSERT INTO trusted_signin_clients(id,account_id,token_hash,label) VALUES($1,$2,$3,$4) \
         RETURNING id,label,last_used_at,revoked_at,created_at",
    )
    .bind(id)
    .bind(account_id)
    .bind(token_hash(&token))
    .bind(input.label.trim())
    .fetch_one(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    audit(
        &state.db,
        Some(account_id),
        None,
        "trusted_client.enrolled",
        json!({"client_id": id}),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(TrustedClientEnrollmentResponse {
            client,
            client_token: token,
        }),
    ))
}

async fn list_trusted_clients(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<TrustedSigninClient>>> {
    let account_id = authenticated_account(&state.db, &headers).await?;
    let clients = sqlx::query_as::query_as("SELECT id,label,last_used_at,revoked_at,created_at FROM trusted_signin_clients WHERE account_id=$1 ORDER BY created_at DESC").bind(account_id).fetch_all(&state.db).await.map_err(|_| ApiError::Internal)?;
    Ok(Json(clients))
}

/// Exchanges a client credential for an ordinary short-lived account session.
async fn trusted_client_login(
    State(state): State<AppState>,
    Json(input): Json<TrustedClientLoginRequest>,
) -> ApiResult<Json<SessionResponse>> {
    if !is_opaque_token_shape(&input.client_token) {
        return Err(ApiError::Unauthorized);
    }
    rate_limit(
        &state.db,
        "trusted-client-login",
        &input.client_id.to_string(),
        10,
        Duration::minutes(15),
    )
    .await?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let account: Option<(Uuid,)> = sqlx::query_as::query_as(
        "UPDATE trusted_signin_clients AS c SET last_used_at=now() FROM accounts AS a \
         WHERE c.id=$1 AND c.token_hash=$2 AND c.revoked_at IS NULL AND c.account_id=a.id \
           AND a.email_verified_at IS NOT NULL RETURNING c.account_id",
    )
    .bind(input.client_id)
    .bind(token_hash(&input.client_token))
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let (account_id,) = account.ok_or(ApiError::Unauthorized)?;
    let access_token = opaque_token();
    let expires_at = Utc::now() + state.session_ttl;
    sqlx::query::query("INSERT INTO sessions(token_hash,account_id,expires_at,trusted_client_id) VALUES($1,$2,$3,$4)")
        .bind(token_hash(&access_token)).bind(account_id).bind(expires_at).bind(input.client_id)
        .execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    audit_tx(
        &mut tx,
        Some(account_id),
        None,
        "trusted_client.login",
        json!({"client_id": input.client_id}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(Json(SessionResponse {
        access_token,
        account_id,
        expires_at,
    }))
}

async fn revoke_trusted_client(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let account_id = authenticated_account(&state.db, &headers).await?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let client: Option<(Uuid,)> = sqlx::query_as::query_as("UPDATE trusted_signin_clients SET revoked_at=now() WHERE id=$1 AND account_id=$2 AND revoked_at IS NULL RETURNING id").bind(id).bind(account_id).fetch_optional(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    client.ok_or(ApiError::NotFound)?;
    sqlx::query::query(
        "UPDATE sessions SET revoked_at=now() WHERE trusted_client_id=$1 AND revoked_at IS NULL",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    audit_tx(
        &mut tx,
        Some(account_id),
        None,
        "trusted_client.revoked",
        json!({"client_id": id}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn register_device(
    State(state): State<AppState>,
    Json(input): Json<RegisterDeviceRequest>,
) -> ApiResult<StatusCode> {
    validate_device_id(&input.device_id)?;
    validate_install_proof(&input.install_proof)?;
    let name = input.display_name.unwrap_or_default();
    if name.len() > 120 {
        return Err(ApiError::BadRequest("display_name is too long"));
    }
    // Only standard self-registered form factors are allowed on /v1/devices/register;
    // enrollment-managed nodes (`linux_headless`, `android_wireless`) use /v1/enrollments.
    let form_factor = match input.form_factor.as_deref() {
        None | Some("desktop") => "desktop",
        Some("headless_cli") => "headless_cli",
        Some(_) => return Err(ApiError::BadRequest("unsupported device form_factor")),
    };
    let platform = normalize_device_platform(input.platform.as_deref());
    let result = sqlx::query::query(
        "INSERT INTO devices(id,install_proof_hash,display_name,form_factor,platform) VALUES($1,$2,$3,$4,$5)",
    )
    .bind(&input.device_id)
    .bind(hash_secret(&input.install_proof)?)
    .bind(name)
    .bind(form_factor)
    .bind(platform)
    .execute(&state.db)
    .await;
    match result {
        Ok(_) => {
            audit(
                &state.db,
                None,
                Some(&input.device_id),
                "device.registered",
                json!({}),
            )
            .await?;
            Ok(StatusCode::CREATED)
        }
        Err(e) if is_unique(&e) => Err(ApiError::Conflict),
        Err(e) => {
            // 记录真实数据库错误详情，避免约束或连接异常被吞成裸 500 无法排查。
            tracing_message(&format!(
                "register_device db error device_id={} form_factor={} platform={:?}: {}",
                input.device_id, form_factor, platform, e
            ));
            Err(ApiError::Internal)
        }
    }
}

// A retained last_seen_at timestamp records history, not current liveness.
// Suspended/revoked devices cannot be online even while an old lease remains.
const OWNED_DEVICES_QUERY: &str =
    "SELECT d.id,d.display_name,d.status,GREATEST(d.last_seen_at,p.updated_at) AS last_seen_at,d.claimed_at, \
     (d.status='active' AND COALESCE(p.expires_at > now(), false)) AS online, \
     (d.status='active' AND COALESCE(p.expires_at > now(), false) AND EXISTS ( \
         SELECT 1 FROM device_endpoint_advertisements e WHERE e.device_id=d.id AND e.expires_at>now() \
     )) AS connection_ready, \
     d.form_factor,d.platform,p.receiver_policy_version, \
     CASE WHEN d.status='active' AND p.expires_at>now() THEN p.allowed_owner_scopes ELSE ARRAY[]::text[] END AS allowed_owner_scopes, \
     CASE WHEN d.status NOT IN ('active','unclaimed') THEN 'isolated' \
          WHEN p.receiver_readiness IN ('paused','isolated') THEN p.receiver_readiness \
          WHEN d.form_factor='android_wireless' AND NOT COALESCE(p.expires_at>now(),false) THEN 'mobile_foreground_required' \
          WHEN d.form_factor='linux_headless' AND NOT COALESCE(p.expires_at>now(),false) THEN 'paused' \
          ELSE COALESCE(p.receiver_readiness,'ready') END AS receiver_readiness \
     FROM devices AS d LEFT JOIN device_presence AS p ON p.device_id=d.id \
     WHERE d.owner_account_id=$1 ORDER BY d.created_at DESC";

/// Returns only devices owned by the authenticated account. Installation
/// proofs and other accounts' inventories are never exposed here.
async fn list_owned_devices(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<OwnedDevice>>> {
    let owner = authenticated_account(&state.db, &headers).await?;
    let devices = sqlx::query_as::query_as(OWNED_DEVICES_QUERY)
        .bind(owner)
        .fetch_all(&state.db)
        .await
        .map_err(|_| ApiError::Internal)?;
    Ok(Json(devices))
}

async fn update_presence(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<PresenceRequest>,
) -> ApiResult<StatusCode> {
    // An endpoint agent proves possession of its installation capability on every presence update.
    let proof = bearer(&headers)?;
    let row: Option<(String,)> =
        sqlx::query_as::query_as("SELECT install_proof_hash FROM devices WHERE id=$1")
            .bind(&id)
            .fetch_optional(&state.db)
            .await
            .map_err(|_| ApiError::Internal)?;
    let (stored_hash,) = row.ok_or(ApiError::NotFound)?;
    if !verify_secret(proof, &stored_hash) {
        return Err(ApiError::Unauthorized);
    }
    // Normalize optional display_name so presence heartbeats only repair missing
    // or generic `localhost` names and never overwrite custom user-assigned names.
    let healed_display_name = input
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|name| {
            !name.is_empty()
                && name.len() <= 120
                && !name.chars().any(char::is_control)
                && !matches!(
                    name.to_ascii_lowercase().as_str(),
                    "localhost"
                        | "localhost.localdomain"
                        | "localhost6"
                        | "localhost6.localdomain6"
                )
        })
        .map(str::to_owned);
    let platform = normalize_device_platform(input.platform.as_deref());
    sqlx::query::query(
        "UPDATE devices SET \
         last_seen_at=CASE WHEN $2 THEN now() ELSE last_seen_at END, \
         display_name=CASE WHEN $3 IS NOT NULL AND (length(trim(display_name)) = 0 OR lower(trim(display_name)) IN ('localhost', 'localhost.localdomain')) THEN $3 ELSE display_name END, \
         platform=COALESCE($4, platform) \
         WHERE id=$1",
    )
    .bind(&id)
    .bind(input.online)
    .bind(healed_display_name.as_deref())
    .bind(platform)
    .execute(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    audit(
        &state.db,
        None,
        Some(&id),
        "device.presence",
        json!({"online": input.online}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Issues endpoint-owned TURN credentials without consuming an account grant.
/// Possession of the device installation proof is the only authorization
/// evidence, and the plaintext remains in the native endpoint process.
async fn issue_device_turn_credentials(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<TurnCredentialResponse>> {
    let turn = state.turn.as_ref().ok_or(ApiError::NotFound)?;
    let proof = bearer(&headers)?;
    let stored: Option<(String,)> = sqlx::query_as::query_as(
        "SELECT install_proof_hash FROM devices WHERE id=$1 AND status='active'",
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    let Some((stored_hash,)) = stored else {
        return Err(ApiError::NotFound);
    };
    if !verify_secret(proof, &stored_hash) {
        return Err(ApiError::Unauthorized);
    }
    let expires_at = Utc::now() + Duration::minutes(5);
    let username = format!("{}:{}", expires_at.timestamp(), Uuid::new_v4());
    let credential = turn_rest_credential(&turn.shared_secret, &username)?;
    audit(
        &state.db,
        None,
        Some(&id),
        "turn.endpoint_credentials_issued",
        json!({"expires_at":expires_at}),
    )
    .await?;
    Ok(Json(TurnCredentialResponse {
        urls: vec![format!("turn:{}?transport=udp", turn.host)],
        username,
        credential,
        expires_at,
    }))
}

async fn publish_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<PublishEndpointRequest>,
) -> ApiResult<Json<PublishEndpointResponse>> {
    let proof = bearer(&headers)?;
    let candidates =
        normalize_endpoint_candidates(input.candidates.clone(), input.candidate.clone())?;
    for candidate in &candidates {
        validate_direct_endpoint(
            candidate,
            &input.certificate_der_b64,
            &input.certificate_fingerprint,
            input.expires_at,
            input.allow_public_candidates || input.turn_candidate.is_some(),
        )?;
    }
    if input.allow_public_candidates
        && !candidates.iter().any(|candidate| {
            candidate
                .parse::<SocketAddr>()
                .ok()
                .is_some_and(is_public_endpoint_candidate)
        })
    {
        return Err(ApiError::BadRequest(
            "public candidate marker requires a public server-reflexive candidate",
        ));
    }
    validate_relay_metadata(
        input.relay_candidate.as_deref(),
        input.relay_route.as_deref(),
        input.expires_at,
    )?;
    if let Some(candidate) = input.turn_candidate.as_deref() {
        validate_turn_candidate(candidate)?;
    }
    let hash: Option<(String,)> = sqlx::query_as::query_as(
        "SELECT install_proof_hash FROM devices WHERE id=$1 AND status='active'",
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    if !hash
        .as_ref()
        .is_some_and(|(stored,)| verify_secret(proof, stored))
    {
        return Err(ApiError::Unauthorized);
    }
    let relay_enabled = input.relay_candidate.is_some();
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let active: Option<(String, Option<Uuid>)> = sqlx::query_as::query_as(
        "SELECT d.form_factor,p.receiver_connection_id FROM devices d
         LEFT JOIN device_presence p ON p.device_id=d.id AND p.expires_at>now()
         WHERE d.id=$1 AND d.status='active' AND d.install_proof_hash=$2 FOR UPDATE OF d",
    )
    .bind(&id)
    .bind(&hash.as_ref().ok_or(ApiError::Unauthorized)?.0)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let (form_factor, current_connection) = active.ok_or(ApiError::Unauthorized)?;
    if !is_standard_ctun_form_factor(&form_factor)
        && (current_connection.is_none() || input.receiver_connection_id != current_connection)
    {
        return Err(ApiError::Unauthorized);
    }

    let key = relay_registry::publication_key(&state, &mut tx, &id, &input).await?;
    let relay_registration = match (input.relay_route.as_deref(), key) {
        (Some(route), Some(key)) => Some(
            opaque_relay::registration_token(
                &key,
                route,
                opaque_relay::Role::Target,
                input.expires_at,
            )
            .ok_or(ApiError::BadRequest("invalid relay expiry"))?,
        ),
        _ => None,
    };
    sqlx::query::query("INSERT INTO device_endpoint_advertisements(device_id,candidate,candidates,certificate_der_b64,certificate_fingerprint,expires_at,relay_candidate,relay_route,turn_candidate,relay_node_id,receiver_connection_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT(device_id) DO UPDATE SET candidate=EXCLUDED.candidate,candidates=EXCLUDED.candidates,certificate_der_b64=EXCLUDED.certificate_der_b64,certificate_fingerprint=EXCLUDED.certificate_fingerprint,expires_at=EXCLUDED.expires_at,relay_candidate=EXCLUDED.relay_candidate,relay_route=EXCLUDED.relay_route,turn_candidate=EXCLUDED.turn_candidate,relay_node_id=EXCLUDED.relay_node_id,receiver_connection_id=EXCLUDED.receiver_connection_id,published_at=now()")
        .bind(&id).bind(&candidates[0]).bind(&candidates).bind(input.certificate_der_b64).bind(input.certificate_fingerprint).bind(input.expires_at).bind(input.relay_candidate).bind(input.relay_route).bind(input.turn_candidate).bind(input.relay_node_id).bind(input.receiver_connection_id)
        .execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    audit_tx(
        &mut tx,
        None,
        Some(&id),
        "device.endpoint_published",
        json!({"expires_at":input.expires_at,"candidate_count":candidates.len(),"relay":relay_enabled}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(Json(PublishEndpointResponse { relay_registration }))
}

/// Withdraws an endpoint's discoverable metadata after proof authentication.
/// Repeated deletes remain successful so endpoint shutdown can safely retry.
async fn delete_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let proof = bearer(&headers)?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    // Discovery takes this same device-row lock before it consumes its session
    // grant, so an endpoint can never be returned after its deletion commits.
    let hash: Option<(String,)> = sqlx::query_as::query_as(
        "SELECT install_proof_hash FROM devices WHERE id=$1 AND status='active' FOR UPDATE",
    )
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    if !hash.is_some_and(|(stored,)| verify_secret(proof, &stored)) {
        return Err(ApiError::Unauthorized);
    }
    sqlx::query::query("DELETE FROM device_endpoint_advertisements WHERE device_id=$1")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    sqlx::query::query(
        "UPDATE direct_ctun_sessions SET revoked_at=COALESCE(revoked_at,now()) \
         WHERE device_id=$1 AND revoked_at IS NULL AND expires_at>now()",
    )
    .bind(&id)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    audit_tx(
        &mut tx,
        None,
        Some(&id),
        "device.endpoint_deleted",
        json!({"direct_sessions_revoked": true}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    notify_direct_revocations(&state, &id).await;
    Ok(StatusCode::NO_CONTENT)
}

fn endpoint_readiness_state(device_present: bool, endpoint_fresh: bool) -> &'static str {
    match (device_present, endpoint_fresh) {
        (true, true) => "ready",
        (false, false) => "unavailable",
        _ => "stale",
    }
}

fn endpoint_readiness_state_with_consent(
    device_present: bool,
    endpoint_fresh: bool,
    requires_local_confirmation: bool,
) -> &'static str {
    if device_present && endpoint_fresh && requires_local_confirmation {
        "confirmation_required"
    } else {
        endpoint_readiness_state(device_present, endpoint_fresh)
    }
}

/// Verifies the exact unconsumed session authorization and reports only the
/// advisory liveness of the existing LAN direct path. It deliberately neither
/// consumes the session artifact nor returns endpoint or transport material.
async fn endpoint_readiness(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<EndpointReadinessRequest>,
) -> ApiResult<Json<EndpointReadinessResponse>> {
    let subject = authenticated_account(&state.db, &headers).await?;
    validate_remote_session_capability(&input.capability)?;
    validate_nonce(&input.nonce)?;
    if !is_opaque_token_shape(&input.session_grant) {
        return Err(ApiError::BadRequest("invalid session_grant"));
    }

    // This is intentionally a SELECT: a preflight must be repeatable and must
    // not consume a grant use, create a direct session, or queue an offer.
    let availability: Option<(bool, bool, bool, bool)> = sqlx::query_as::query_as(
        "SELECT COALESCE(p.expires_at > now(), false) AS device_present, \
                COALESCE(e.expires_at > now(), false) AS endpoint_fresh, \
                g.requires_local_confirmation, d.owner_account_id IS NOT DISTINCT FROM $2 \
         FROM session_grants AS sg \
         JOIN access_grants AS g ON g.id=sg.access_grant_id \
         JOIN devices AS d ON d.id=sg.device_id \
         LEFT JOIN device_presence AS p ON p.device_id=sg.device_id \
         LEFT JOIN device_endpoint_advertisements AS e ON e.device_id=sg.device_id \
         WHERE sg.token_hash=$1 AND sg.subject_account_id=$2 AND sg.device_id=$3 \
           AND sg.capability=$4 AND sg.nonce_hash=$5 AND sg.consumed_at IS NULL \
           AND sg.expires_at > now() AND g.device_id=d.id AND g.revoked_at IS NULL \
           AND g.starts_at <= now() AND g.expires_at > now() AND g.capabilities ? $4 \
           AND d.status='active'",
    )
    .bind(token_hash(&input.session_grant))
    .bind(subject)
    .bind(&id)
    .bind(&input.capability)
    .bind(token_hash(&input.nonce))
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    let (device_present, endpoint_fresh, requires_local_confirmation, same_account) =
        availability.ok_or(ApiError::Forbidden)?;
    if same_account {
        return Err(primary_device::protocol_required());
    }

    Ok(Json(EndpointReadinessResponse {
        state: endpoint_readiness_state_with_consent(
            device_present,
            endpoint_fresh,
            requires_local_confirmation,
        ),
    }))
}

async fn discover_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<DiscoverEndpointRequest>,
) -> ApiResult<Json<DeviceEndpointAdvertisement>> {
    let subject = authenticated_account(&state.db, &headers).await?;
    validate_remote_session_capability(&input.capability)?;
    validate_nonce(&input.nonce)?;
    if !is_opaque_token_shape(&input.session_grant) {
        return Err(ApiError::BadRequest("invalid session_grant"));
    }
    if input.approval_mode == ApprovalMode::OwnerPolicy {
        return Err(ApiError::Forbidden);
    }
    // Discovery consumes the same one-time artifact that authorizes the
    // direct CTUN open; a browser cannot fetch an endpoint then replay it.
    // Locking the device serializes this state transition with endpoint delete.
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let active: Option<(Option<Uuid>, String)> = sqlx::query_as::query_as(
        "SELECT owner_account_id,form_factor FROM devices WHERE id=$1 AND status='active' FOR UPDATE",
    )
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let (owner, form_factor) = active.ok_or(ApiError::Forbidden)?;
    if owner == Some(subject) {
        return Err(primary_device::protocol_required());
    }
    if !is_standard_ctun_form_factor(&form_factor) {
        return Err(ApiError::Forbidden);
    }
    // Serialize grant revocation with creation of the derived session so the
    // revoker's session update cannot miss a concurrent insert.
    let active_grant: Option<Uuid> = sqlx::query_scalar::query_scalar(
        "SELECT g.id FROM access_grants g JOIN session_grants sg ON sg.access_grant_id=g.id \
         WHERE sg.token_hash=$1 AND g.revoked_at IS NULL FOR SHARE OF g",
    )
    .bind(token_hash(&input.session_grant))
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    if active_grant.is_none() {
        return Err(ApiError::Forbidden);
    }
    let granted: Option<(Uuid, bool)> = sqlx::query_as::query_as("UPDATE session_grants sg SET consumed_at=now() FROM access_grants g,devices d \
         WHERE sg.token_hash=$1 AND sg.subject_account_id=$2 AND sg.device_id=$3 AND sg.capability=$4 AND sg.nonce_hash=$5 \
           AND sg.consumed_at IS NULL AND sg.expires_at>now() AND sg.access_grant_id=g.id AND g.revoked_at IS NULL AND g.starts_at<=now() AND g.expires_at>now() \
           AND g.device_id=sg.device_id AND g.device_id=d.id AND d.status='active' AND g.capabilities ? $4 \
           RETURNING sg.access_grant_id,g.requires_local_confirmation").bind(token_hash(&input.session_grant)).bind(subject).bind(&id).bind(&input.capability).bind(token_hash(&input.nonce))
        .fetch_optional(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    let (grant_id, requires_local_confirmation) = granted.ok_or(ApiError::Forbidden)?;
    let direct_session_id = Uuid::new_v4();
    let session_expires = Utc::now() + Duration::minutes(5);
    sqlx::query::query("INSERT INTO direct_ctun_sessions(id,access_grant_id,device_id,capability,nonce_hash,expires_at) VALUES($1,$2,$3,$4,$5,$6)")
        .bind(direct_session_id).bind(grant_id).bind(&id).bind(&input.capability).bind(token_hash(&input.nonce)).bind(session_expires)
        .execute(&mut *tx).await.map_err(|error| {
            if is_unique(&error) { ApiError::Conflict } else { ApiError::Internal }
        })?;
    let endpoint: Option<DeviceEndpointAdvertisement> = sqlx::query_as::query_as("SELECT $2 AS direct_session_id,$4 AS authorization_id,CASE WHEN cardinality(candidates)>0 THEN candidates[1] ELSE candidate END AS candidate,CASE WHEN cardinality(candidates)>0 THEN candidates ELSE ARRAY[candidate] END AS candidates,certificate_der_b64,certificate_fingerprint,LEAST(expires_at,$3) AS expires_at,relay_candidate,relay_route,turn_candidate,relay_node_id FROM device_endpoint_advertisements WHERE device_id=$1 AND expires_at>now()")
        .bind(&id).bind(direct_session_id).bind(session_expires).bind(grant_id)
        .fetch_optional(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    let mut endpoint = endpoint.ok_or(ApiError::Conflict)?;
    decorate_endpoint(&state, &mut endpoint).await?;
    let offer = json!({
        "type":"direct_offer",
        "direct_session_id":direct_session_id,
        "access_grant_id":grant_id,
        "capability":input.capability,
        "nonce":input.nonce,
        "expires_at":endpoint.expires_at,
        "requires_local_confirmation":requires_local_confirmation
    });
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    // Hold the dispatch locks through enqueue, then release them before
    // waiting for device consent.
    let dispatch = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let queued = dispatch_direct_offer(
        dispatch,
        &id,
        direct_session_id,
        state
            .signaling
            .queue_direct_offer(&id, direct_session_id, offer),
    )
    .await?
    .unwrap_or(Err(DirectOfferFailure::Denied));
    let (acknowledgment, queued_connection) = match queued {
        Ok(queued) => {
            let connection = queued.0;
            let decision = state
                .signaling
                .wait_for_direct_offer(queued, direct_session_id, DIRECT_OFFER_ACK_TIMEOUT)
                .await;
            (decision, Some(connection))
        }
        Err(failure) => (Err(failure), None),
    };
    let active: Option<(Uuid,)> = sqlx::query_as::query_as(
        "SELECT id FROM direct_ctun_sessions WHERE id=$1 AND device_id=$2 AND revoked_at IS NULL AND expires_at>now()",
    )
    .bind(direct_session_id)
    .bind(&id)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    if acknowledgment != Ok(OfferConsent::Once) || active.is_none() {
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
                    &id,
                    connection,
                    json!({"type":"direct_revoke","direct_session_id":direct_session_id}),
                )
                .await;
        }
        return Err(ApiError::Conflict);
    }
    audit(
        &state.db,
        Some(subject),
        Some(&id),
        "device.endpoint_discovered",
        json!({"grant_id":grant_id,"capability":input.capability,"approval_mode":input.approval_mode}),
    )
    .await?;
    Ok(Json(endpoint))
}

// Revocation updates this row before publishing a revoke frame. PostgreSQL
// rechecks the predicate after a concurrent update and holds the share lock
// until the offer has been enqueued.
async fn dispatch_direct_offer<T>(
    mut tx: Transaction<'_, Postgres>,
    device_id: &str,
    session: Uuid,
    enqueue: impl std::future::Future<Output = T>,
) -> ApiResult<Option<T>> {
    let active: Option<Uuid> = sqlx::query_scalar::query_scalar(
        "SELECT id FROM direct_ctun_sessions WHERE id=$1 AND device_id=$2 \
         AND revoked_at IS NULL AND expires_at>clock_timestamp() FOR SHARE",
    )
    .bind(session)
    .bind(device_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let queued = if active.is_some() {
        Some(enqueue.await)
    } else {
        None
    };
    tx.rollback().await.map_err(|_| ApiError::Internal)?;
    Ok(queued)
}

/// Refreshes the current endpoint advertisement for an already-established
/// durable direct session. This does not consume another grant use or create
/// another direct session; it only re-reads the target's current candidates
/// and rebinds the response to the exact live session tuple.
async fn refresh_direct_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<RefreshDirectEndpointRequest>,
) -> ApiResult<Json<DeviceEndpointAdvertisement>> {
    let actor = authenticated_account(&state.db, &headers).await?;
    validate_remote_session_capability(&input.capability)?;
    validate_nonce(&input.nonce)?;
    let actor_key = actor.to_string();
    rate_limit(
        &state.db,
        "direct-session-endpoint-refresh",
        &actor_key,
        120,
        Duration::minutes(15),
    )
    .await?;
    let mut endpoint: DeviceEndpointAdvertisement = sqlx::query_as::query_as(
        "SELECT s.id AS direct_session_id,s.access_grant_id AS authorization_id,\
                CASE WHEN cardinality(e.candidates)>0 THEN e.candidates[1] ELSE e.candidate END AS candidate, \
                CASE WHEN cardinality(e.candidates)>0 THEN e.candidates ELSE ARRAY[e.candidate] END AS candidates, \
                e.certificate_der_b64,e.certificate_fingerprint, \
                LEAST(s.expires_at,g.expires_at,e.expires_at) AS expires_at, \
                e.relay_candidate,e.relay_route,e.turn_candidate,e.relay_node_id \
         FROM direct_ctun_sessions s \
         JOIN access_grants g ON g.id=s.access_grant_id \
         JOIN devices d ON d.id=s.device_id \
         JOIN device_endpoint_advertisements e ON e.device_id=s.device_id \
         WHERE s.id=$1 AND s.capability=$2 AND s.nonce_hash=$3 \
           AND s.access_grant_id IS NOT NULL AND s.revoked_at IS NULL AND s.expires_at>now() \
           AND g.revoked_at IS NULL AND g.starts_at<=now() AND g.expires_at>now() \
           AND g.capabilities ? $2 AND (g.issuer_account_id=$4 OR g.subject_account_id=$4) \
           AND d.owner_account_id IS DISTINCT FROM g.subject_account_id AND d.status='active' AND e.expires_at>now()",
    )
    .bind(id)
    .bind(&input.capability)
    .bind(token_hash(&input.nonce))
    .bind(actor)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?
    .ok_or(ApiError::Forbidden)?;
    // 查询会话所属设备与原始过期时间，确保持久会话与既有中继路由在刷新时保持完整 9 分钟令牌窗口。
    let (session_device_id, session_expires): (String, DateTime<Utc>) = sqlx::query_as::query_as(
        "SELECT device_id,expires_at FROM direct_ctun_sessions WHERE id=$1",
    )
    .bind(id)
    .fetch_one(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    if input.capability == "device.connect" && session_expires.timestamp() == 253402300799 {
        endpoint.session_expires_at = Some(session_expires);
    }
    decorate_endpoint(&state, &mut endpoint).await?;
    if let Some(route) = input.active_relay_route.as_deref() {
        let token_expiry = relay_registry::initiator_relay_token_expiry(
            Utc::now(),
            endpoint.expires_at,
            endpoint.session_expires_at,
        );
        endpoint.active_relay_registration =
            relay_registry::sign_initiator_renewal(&state, &session_device_id, route, token_expiry)
                .await?;
    }
    audit(
        &state.db,
        Some(actor),
        None,
        "direct_session.endpoint_refreshed",
        json!({"direct_session_id":id,"capability":input.capability}),
    )
    .await?;
    Ok(Json(endpoint))
}

/// Refreshes endpoint candidates for a live temporary session. The original
/// temporary credential is required again, but no temporary-access use is
/// consumed and no new target offer is queued.
async fn refresh_temporary_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<RefreshTemporaryEndpointRequest>,
) -> ApiResult<Json<DeviceEndpointAdvertisement>> {
    validate_device_id(&input.device_id)?;
    validate_remote_session_capability(&input.capability)?;
    validate_nonce(&input.nonce)?;
    if !(8..=256).contains(&input.credential.len()) {
        return Err(ApiError::CredentialUnauthorized);
    }
    rate_limit(
        &state.db,
        "temporary-endpoint-refresh",
        &input.device_id,
        120,
        Duration::minutes(15),
    )
    .await?;
    // Only an invitation's short admission lifetime can end before its accepted session.
    let verifier_row: Option<(String, DateTime<Utc>)> = sqlx::query_as::query_as(
        "SELECT a.verifier,LEAST(s.expires_at,CASE WHEN a.kind<>'invitation' OR s.capability<>'device.connect' THEN a.expires_at END) \
         FROM direct_ctun_sessions s JOIN device_temporary_access a ON a.id=s.temporary_access_id \
         JOIN devices d ON d.id=s.device_id \
         WHERE s.id=$1 AND s.device_id=$2 AND s.capability=$3 AND s.nonce_hash=$4 \
           AND s.access_grant_id IS NULL AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp() \
           AND a.revoked_at IS NULL AND d.status='active' \
           AND (a.kind='invitation' OR a.issuer_installation_epoch=d.installation_epoch) \
           AND ((a.kind='invitation' AND s.capability='device.connect') OR a.expires_at IS NULL OR a.expires_at>clock_timestamp())",
    )
    .bind(input.direct_session_id)
    .bind(&input.device_id)
    .bind(&input.capability)
    .bind(token_hash(&input.nonce))
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    let Some((verifier, session_expires)) = verifier_row else {
        return Err(ApiError::Unauthorized);
    };
    if !verify_secret(&input.credential, &verifier) {
        return Err(ApiError::Unauthorized);
    }
    let mut endpoint: DeviceEndpointAdvertisement = sqlx::query_as::query_as(
        "SELECT s.id AS direct_session_id,a.id AS authorization_id,\
                CASE WHEN cardinality(e.candidates)>0 THEN e.candidates[1] ELSE e.candidate END AS candidate, \
                CASE WHEN cardinality(e.candidates)>0 THEN e.candidates ELSE ARRAY[e.candidate] END AS candidates, \
                e.certificate_der_b64,e.certificate_fingerprint, \
                LEAST(s.expires_at,e.expires_at,CASE WHEN a.kind<>'invitation' OR s.capability<>'device.connect' THEN a.expires_at END) AS expires_at, \
                e.relay_candidate,e.relay_route,e.turn_candidate,e.relay_node_id \
         FROM direct_ctun_sessions s \
         JOIN device_temporary_access a ON a.id=s.temporary_access_id \
         JOIN devices d ON d.id=s.device_id \
         JOIN device_endpoint_advertisements e ON e.device_id=s.device_id \
         WHERE s.id=$1 AND s.device_id=$2 AND s.capability=$3 AND s.nonce_hash=$4 \
           AND s.access_grant_id IS NULL AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp() \
           AND a.revoked_at IS NULL AND d.status='active' AND e.expires_at>clock_timestamp() \
           AND (a.kind='invitation' OR a.issuer_installation_epoch=d.installation_epoch) \
           AND ((a.kind='invitation' AND s.capability='device.connect') OR a.expires_at IS NULL OR a.expires_at>clock_timestamp())",
    )
    .bind(input.direct_session_id)
    .bind(&input.device_id)
    .bind(&input.capability)
    .bind(token_hash(&input.nonce))
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?
    .ok_or(ApiError::Conflict)?;
    endpoint.session_expires_at = temporary_session_wire_expiry(
        &input.capability,
        session_expires,
        input.supports_finite_session_expiry,
    );
    decorate_endpoint(&state, &mut endpoint).await?;
    if let Some(route) = input.active_relay_route.as_deref() {
        let token_expiry = relay_registry::initiator_relay_token_expiry(
            Utc::now(),
            endpoint.expires_at,
            endpoint.session_expires_at,
        );
        endpoint.active_relay_registration =
            relay_registry::sign_initiator_renewal(&state, &input.device_id, route, token_expiry)
                .await?;
    }
    primary_device::renew(&state, &headers, input.direct_session_id, &input.device_id).await?;
    audit(
        &state.db,
        None,
        Some(&input.device_id),
        "temporary_access.endpoint_refreshed",
        json!({"direct_session_id":input.direct_session_id,"capability":input.capability}),
    )
    .await?;
    Ok(Json(endpoint))
}

async fn claim_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<ClaimRequest>,
) -> ApiResult<StatusCode> {
    let account_id = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, account_id).await?;
    let mut transaction = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let row: Option<(String, Option<Uuid>, String)> = sqlx::query_as::query_as(
        "SELECT install_proof_hash,owner_account_id,status FROM devices WHERE id=$1 AND form_factor IN ('desktop','headless_cli') FOR UPDATE",
    )
    .bind(&id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| ApiError::Internal)?;
    let (stored_hash, owner, status) = row.ok_or(ApiError::NotFound)?;
    if owner.is_some() || status != "unclaimed" {
        return Err(ApiError::Conflict);
    }
    // A boolean supplied by an account client is not endpoint confirmation.
    // Until a device-authenticated confirmation record is provided over WSS,
    // possession of the installation proof is the supported strong proof.
    let proof = input.install_proof.as_deref().ok_or(ApiError::Forbidden)?;
    validate_install_proof(proof)?;
    if !verify_secret(proof, &stored_hash) {
        return Err(ApiError::Forbidden);
    }
    primary_device::lock_account(&mut transaction, account_id).await?;
    primary_device::require_live_account_session(&mut transaction, account_id, &headers).await?;
    let result = sqlx::query::query("UPDATE devices SET owner_account_id=$2,status='active',claimed_at=clock_timestamp() WHERE id=$1 AND status='unclaimed'")
        .bind(&id).bind(account_id).execute(&mut *transaction).await.map_err(|_| ApiError::Internal)?;
    if result.rows_affected() != 1 {
        return Err(ApiError::Conflict);
    }
    audit_tx(
        &mut transaction,
        Some(account_id),
        Some(&id),
        "device.claimed",
        json!({"method":"install_proof"}),
    )
    .await?;
    primary_device_default::initialize(&mut transaction, account_id, &id).await?;
    transaction.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_device_authorizations(
    tx: &mut Transaction<'_, Postgres>,
    device_id: &str,
) -> ApiResult<()> {
    // Revoking the durable grants and consuming every outstanding derived
    // grant happens in the same transaction as the lifecycle state change.
    // This makes it impossible to race a session-grant consume against a
    // completed transfer, unbind, isolation, or retirement.
    sqlx::query::query(
        "UPDATE access_grants SET revoked_at=COALESCE(revoked_at, now()) WHERE device_id=$1",
    )
    .bind(device_id)
    .execute(&mut **tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    sqlx::query::query(
        "UPDATE session_grants SET consumed_at=COALESCE(consumed_at, now()) \
         WHERE device_id=$1 AND consumed_at IS NULL",
    )
    .bind(device_id)
    .execute(&mut **tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    sqlx::query::query(
        "UPDATE direct_ctun_sessions SET revoked_at=COALESCE(revoked_at,now()) WHERE device_id=$1",
    )
    .bind(device_id)
    .execute(&mut **tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    sqlx::query::query(
        "UPDATE device_temporary_access SET revoked_at=COALESCE(revoked_at,now()) WHERE device_id=$1 AND revoked_at IS NULL",
    )
    .bind(device_id)
    .execute(&mut **tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    sqlx::query::query(
        "UPDATE device_ssh_access_tokens SET revoked_at=COALESCE(revoked_at,now()) WHERE device_id=$1 AND revoked_at IS NULL",
    )
    .bind(device_id)
    .execute(&mut **tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    Ok(())
}

async fn enforce_device_revocation(state: &AppState, device_id: &str) {
    // 先尝试向在线设备推送全量 MagicDNS 终端切断信号，再踢出信令连接，确保 Relay 桥接会立即终止。
    let _ = state
        .signaling
        .send_device(device_id, json!({ "type": "mdns_ssh_revoke_all" }))
        .await;
    state.signaling.revoke_device_connections(device_id).await;
    state.webssh_hub.revoke_device(device_id).await;
}
async fn notify_direct_revocations(state: &AppState, device_id: &str) {
    let rows: Vec<(Uuid,)> = sqlx::query_as::query_as("SELECT id FROM direct_ctun_sessions WHERE device_id=$1 AND revoked_at IS NOT NULL AND expires_at>now()")
        .bind(device_id).fetch_all(&state.db).await.unwrap_or_default();
    for (id,) in rows {
        let _ = state
            .signaling
            .send_device(
                device_id,
                json!({"type":"direct_revoke","direct_session_id":id}),
            )
            .await;
    }
}

async fn request_transfer(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<TransferRequest>,
) -> ApiResult<Json<DeviceTransfer>> {
    let owner = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, owner).await?;
    if input.target_account_id == owner
        || input.expires_at <= Utc::now()
        || input.expires_at > Utc::now() + Duration::days(7)
    {
        return Err(ApiError::BadRequest(
            "transfer expiry must be within seven days and target must differ",
        ));
    }
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let target: Option<(Uuid,)> = sqlx::query_as::query_as(
        "SELECT id FROM accounts WHERE id=$1 AND email_verified_at IS NOT NULL",
    )
    .bind(input.target_account_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    if target.is_none() {
        return Err(ApiError::NotFound);
    }
    let changed: Option<(String,)> = sqlx::query_as::query_as("UPDATE devices SET status='transfer_pending' WHERE id=$1 AND owner_account_id=$2 AND status='active' AND form_factor IN ('desktop','headless_cli') RETURNING id").bind(&id).bind(owner).fetch_optional(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    if changed.is_none() {
        return Err(ApiError::Conflict);
    }
    let revoked = primary_device::invalidate_device(&mut tx, owner, &id, true).await?;
    let transfer: DeviceTransfer = sqlx::query_as::query_as("INSERT INTO device_transfers(id,device_id,from_account_id,to_account_id,expires_at) VALUES($1,$2,$3,$4,$5) \
         RETURNING id,device_id,from_account_id,to_account_id,status,expires_at,completed_at,cancelled_at,created_at").bind(Uuid::new_v4()).bind(&id).bind(owner).bind(input.target_account_id).bind(input.expires_at)
        .fetch_one(&mut *tx).await.map_err(|e| if is_unique(&e) { ApiError::Conflict } else { ApiError::Internal })?;
    audit_tx(&mut tx, Some(owner), Some(&id), "device.transfer_requested", json!({"transfer_id":transfer.id,"target_account_id":input.target_account_id,"expires_at":input.expires_at})).await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    primary_device::notify(&state, revoked).await;
    Ok(Json(transfer))
}

async fn cancel_transfer(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let owner = authenticated_account(&state.db, &headers).await?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let transfer: Option<(Uuid,)> = sqlx::query_as::query_as("UPDATE device_transfers SET status='cancelled',cancelled_at=now() WHERE device_id=$1 AND from_account_id=$2 AND status='pending' RETURNING id").bind(&id).bind(owner).fetch_optional(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    let (transfer_id,) = transfer.ok_or(ApiError::NotFound)?;
    let restored = sqlx::query::query("UPDATE devices SET status='active' WHERE id=$1 AND owner_account_id=$2 AND status='transfer_pending'")
        .bind(&id).bind(owner).execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    if restored.rows_affected() != 1 {
        return Err(ApiError::Conflict);
    }
    audit_tx(
        &mut tx,
        Some(owner),
        Some(&id),
        "device.transfer_cancelled",
        json!({"transfer_id":transfer_id}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_transfers(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<DeviceTransfer>>> {
    let account = authenticated_account(&state.db, &headers).await?;
    // Expired transfers cannot leave the endpoint frozen indefinitely.
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    sqlx::query::query("UPDATE device_transfers SET status='expired' WHERE status='pending' AND expires_at <= now()")
        .execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    sqlx::query::query("UPDATE devices d SET status='active' FROM device_transfers t WHERE d.id=t.device_id AND t.status='expired' AND d.status='transfer_pending'")
        .execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    let rows = sqlx::query_as::query_as("SELECT id,device_id,from_account_id,to_account_id,status,expires_at,completed_at,cancelled_at,created_at FROM device_transfers WHERE from_account_id=$1 OR to_account_id=$1 ORDER BY created_at DESC")
        .bind(account).fetch_all(&state.db).await.map_err(|_| ApiError::Internal)?;
    Ok(Json(rows))
}

// A change of owner must not leave the previous account's login or
// network addresses attached to the installation. Kick sockets after commit.
async fn detach_installation(
    tx: &mut Transaction<'_, Postgres>,
    id: &str,
    owner: Uuid,
) -> ApiResult<Vec<(Uuid, String)>> {
    let ips: Vec<(Uuid, String)> = sqlx::query_as::query_as(
        "DELETE FROM virtual_lan_devices WHERE device_id=$1 RETURNING network_id,virtual_ip",
    )
    .bind(id)
    .fetch_all(&mut **tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    sqlx::query::query("UPDATE sessions SET revoked_at=now() WHERE installation_id=$1 AND account_id=$2 AND revoked_at IS NULL")
        .bind(id).bind(owner).execute(&mut **tx).await.map_err(|_| ApiError::Internal)?;
    sqlx::query::query("DELETE FROM device_presence WHERE device_id=$1")
        .bind(id).execute(&mut **tx).await.map_err(|_| ApiError::Internal)?;
    Ok(ips)
}

async fn accept_transfer(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(transfer_id): Path<Uuid>,
    Json(input): Json<TransferAcceptRequest>,
) -> ApiResult<StatusCode> {
    let new_owner = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, new_owner).await?;
    validate_install_proof(&input.install_proof)?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let transfer: Option<(String, Uuid, String)> = sqlx::query_as::query_as("SELECT t.device_id,t.from_account_id,d.install_proof_hash FROM device_transfers t JOIN devices d ON d.id=t.device_id \
         WHERE t.id=$1 AND t.to_account_id=$2 AND t.status='pending' AND t.expires_at > now() \
           AND d.status='transfer_pending' AND d.owner_account_id=t.from_account_id FOR UPDATE").bind(transfer_id).bind(new_owner).fetch_optional(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    let (device_id, former_owner, install_hash) = transfer.ok_or(ApiError::NotFound)?;
    if !verify_secret(&input.install_proof, &install_hash) {
        return Err(ApiError::Forbidden);
    }
    primary_device_default::lock_transfer_accounts(&mut tx, former_owner, new_owner).await?;
    primary_device::require_live_account_session(&mut tx, new_owner, &headers).await?;
    let revoked =
        primary_device::invalidate_device(&mut tx, former_owner, &device_id, false).await?;
    revoke_device_authorizations(&mut tx, &device_id).await?;
    let ips = detach_installation(&mut tx, &device_id, former_owner).await?;
    sqlx::query::query("DELETE FROM device_roles WHERE device_id=$1")
        .bind(&device_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    sqlx::query::query(
        "UPDATE devices SET owner_account_id=$2,status='active',claimed_at=clock_timestamp() WHERE id=$1",
    )
    .bind(&device_id)
    .bind(new_owner)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    sqlx::query::query("UPDATE device_transfers SET status='completed',completed_at=now() WHERE id=$1 AND status='pending'")
        .bind(transfer_id).execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    audit_tx(
        &mut tx,
        Some(new_owner),
        Some(&device_id),
        "device.transfer_completed",
        json!({"transfer_id":transfer_id,"former_owner":former_owner,"proof":"install_proof"}),
    )
    .await?;
    primary_device_default::initialize(&mut tx, new_owner, &device_id).await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    for (network, ip) in ips {
        state.virtual_lan_hub.kick(network, &ip).await;
    }
    primary_device::notify(&state, revoked).await;
    enforce_device_revocation(&state, &device_id).await;
    notify_direct_revocations(&state, &device_id).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn bind_device_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let account = authenticated_account(&state.db, &headers).await?;
    let identity = primary_device::Identity::for_session(&headers, &id)?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let devices = primary_device::Installations::lock(&mut tx, account, None, &id).await?;
    devices.authenticated(account, identity)?;
    let result = sqlx::query::query(
        "UPDATE sessions SET installation_id=$1 WHERE token_hash=$2 AND account_id=$3
         AND revoked_at IS NULL AND expires_at>now()",
    )
    .bind(id)
    .bind(token_hash(bearer(&headers)?))
    .bind(account)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    if result.rows_affected() != 1 {
        return Err(ApiError::Unauthorized);
    }
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let owner = authenticated_account(&state.db, &headers).await?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    sqlx::query::query("SELECT id FROM devices WHERE id=$1 AND owner_account_id=$2 FOR UPDATE")
        .bind(&id)
        .bind(owner)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?
        .ok_or(ApiError::NotFound)?;
    let mut revoked = primary_device::invalidate_device(&mut tx, owner, &id, true).await?;
    let ips = detach_installation(&mut tx, &id, owner).await?;
    let direct: Vec<(String, Uuid)> = sqlx::query_as::query_as(
        "DELETE FROM direct_ctun_sessions WHERE device_id=$1 OR controller_device_id=$1 RETURNING device_id,id",
    ).bind(&id).fetch_all(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    revoked.extend(direct);
    revoked.sort_unstable();
    revoked.dedup();
    // Delete restrictive foreign keys in dependency order. Presence, endpoints,
    // SSH tokens and temporary credentials cascade with the device row.
    for statement in [
        "DELETE FROM session_grants WHERE device_id=$1",
        "DELETE FROM access_grants WHERE device_id=$1",
        "DELETE FROM device_transfers WHERE device_id=$1",
        "DELETE FROM device_enrollments WHERE device_id=$1",
        "DELETE FROM primary_device_recovery WHERE device_id=$1 OR previous_id=$1",
        "DELETE FROM devices WHERE id=$1",
    ] {
        sqlx::query::query(statement)
            .bind(&id)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
    }
    audit_tx(&mut tx, Some(owner), Some(&id), "device.deleted", json!({})).await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    for (network, ip) in ips {
        state.virtual_lan_hub.kick(network, &ip).await;
    }
    primary_device::notify(&state, revoked).await;
    enforce_device_revocation(&state, &id).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn unbind_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    lifecycle_owner_action(&state, &headers, &id, "unbound", "unclaimed", false).await
}
async fn isolate_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    lifecycle_owner_action(&state, &headers, &id, "isolated", "isolated", false).await
}
async fn retire_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    lifecycle_owner_action(&state, &headers, &id, "retired", "retired", true).await
}
async fn lifecycle_owner_action(
    state: &AppState,
    headers: &HeaderMap,
    id: &str,
    event: &str,
    next_status: &str,
    clear_owner: bool,
) -> ApiResult<StatusCode> {
    let owner = authenticated_account(&state.db, headers).await?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let row: Option<(String,)> = sqlx::query_as::query_as("SELECT id FROM devices WHERE id=$1 AND owner_account_id=$2 AND status NOT IN ('retired','unclaimed') FOR UPDATE")
        .bind(id).bind(owner).fetch_optional(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    if row.is_none() {
        return Err(ApiError::NotFound);
    }
    let revoked = primary_device::invalidate_device(&mut tx, owner, id, true).await?;
    revoke_device_authorizations(&mut tx, id).await?;
    sqlx::query::query("UPDATE device_transfers SET status='cancelled',cancelled_at=now() WHERE device_id=$1 AND status='pending'")
        .bind(id).execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    let ips = if clear_owner || next_status == "unclaimed" {
        detach_installation(&mut tx, id, owner).await?
    } else {
        Vec::new()
    };
    if clear_owner {
        // A retired instance cannot authenticate again.  Its old proof is
        // replaced with a random verifier; recovery requires a new install.
        let dead_proof = opaque_token();
        let dead_hash = hash_secret(&dead_proof)?;
        sqlx::query::query("UPDATE devices SET owner_account_id=NULL,status=$2,install_proof_hash=$3,last_seen_at=NULL WHERE id=$1")
            .bind(id).bind(next_status).bind(dead_hash).execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    } else if next_status == "unclaimed" {
        sqlx::query::query(
            "UPDATE devices SET owner_account_id=NULL,status=$2,claimed_at=NULL WHERE id=$1",
        )
        .bind(id)
        .bind(next_status)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    } else {
        sqlx::query::query("UPDATE devices SET status=$2 WHERE id=$1")
            .bind(id)
            .bind(next_status)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
    }
    audit_tx(
        &mut tx,
        Some(owner),
        Some(id),
        &format!("device.{event}"),
        json!({"sessions_revoked":true,"grants_revoked":true}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    for (network, ip) in ips {
        state.virtual_lan_hub.kick(network, &ip).await;
    }
    primary_device::notify(state, revoked).await;
    enforce_device_revocation(state, id).await;
    notify_direct_revocations(state, id).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn grant_auditor(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<AuditorRequest>,
) -> ApiResult<StatusCode> {
    let owner = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, owner).await?;
    let result = sqlx::query::query("INSERT INTO device_roles(device_id,account_id,role) SELECT id,$2,'auditor' FROM devices WHERE id=$1 AND owner_account_id=$3 AND status='active' ON CONFLICT DO NOTHING")
        .bind(&id).bind(input.account_id).bind(owner).execute(&state.db).await.map_err(|_| ApiError::Internal)?;
    if result.rows_affected() != 1 {
        return Err(ApiError::NotFound);
    }
    audit(
        &state.db,
        Some(owner),
        Some(&id),
        "device.auditor_granted",
        json!({"account_id":input.account_id}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn revoke_auditor(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, account_id)): Path<(String, Uuid)>,
) -> ApiResult<StatusCode> {
    let owner = authenticated_account(&state.db, &headers).await?;
    let result = sqlx::query::query("DELETE FROM device_roles r USING devices d WHERE r.device_id=$1 AND r.account_id=$2 AND r.role='auditor' AND d.id=r.device_id AND d.owner_account_id=$3")
        .bind(&id).bind(account_id).bind(owner).execute(&state.db).await.map_err(|_| ApiError::Internal)?;
    if result.rows_affected() != 1 {
        return Err(ApiError::NotFound);
    }
    audit(
        &state.db,
        Some(owner),
        Some(&id),
        "device.auditor_revoked",
        json!({"account_id":account_id}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn create_grant(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<CreateGrantRequest>,
) -> ApiResult<Json<Grant>> {
    let issuer = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, issuer).await?;
    let now = Utc::now();
    let starts_at = input.starts_at.unwrap_or(now);
    validate_grant_schedule(starts_at, input.expires_at, now)?;
    if input.max_uses.is_some_and(|uses| uses < 1) {
        return Err(ApiError::BadRequest("max_uses must be positive"));
    }
    validate_capabilities(&input.capabilities)?;
    let owned: Option<(String,)> = sqlx::query_as::query_as(
        "SELECT id FROM devices WHERE id=$1 AND owner_account_id=$2 AND status='active'",
    )
    .bind(&id)
    .bind(issuer)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    if owned.is_none() {
        return Err(ApiError::Forbidden);
    }
    if input.subject_account_id == issuer {
        return Err(primary_device::protocol_required());
    }
    let subject_exists: Option<(Uuid, Option<DateTime<Utc>>)> =
        sqlx::query_as::query_as("SELECT id,email_verified_at FROM accounts WHERE id=$1")
            .bind(input.subject_account_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|_| ApiError::Internal)?;
    let (_, subject_verified_at) = subject_exists.ok_or(ApiError::NotFound)?;
    validate_unattended_grant_subject(
        subject_verified_at.is_some(),
        input.requires_local_confirmation,
    )?;
    let grant_id = Uuid::new_v4();
    let capabilities = serde_json::to_value(&input.capabilities).map_err(|_| ApiError::Internal)?;
    let grant: Grant = sqlx::query_as::query_as("INSERT INTO access_grants(id,issuer_account_id,subject_account_id,device_id,capabilities,requires_local_confirmation,starts_at,expires_at,max_uses) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id,issuer_account_id,subject_account_id,device_id,capabilities,requires_local_confirmation,starts_at,expires_at,max_uses,uses,revoked_at,created_at")
        .bind(grant_id).bind(issuer).bind(input.subject_account_id).bind(&id).bind(capabilities).bind(input.requires_local_confirmation).bind(starts_at).bind(input.expires_at).bind(input.max_uses).fetch_one(&state.db).await.map_err(|_| ApiError::Internal)?;
    audit(&state.db, Some(issuer), Some(&id), "grant.created", json!({"grant_id": grant_id, "subject": input.subject_account_id, "capabilities": input.capabilities})).await?;
    Ok(Json(grant))
}

async fn list_grants(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Vec<Grant>>> {
    let account = authenticated_account(&state.db, &headers).await?;
    let owns: Option<(String,)> =
        sqlx::query_as::query_as("SELECT id FROM devices WHERE id=$1 AND owner_account_id=$2")
            .bind(&id)
            .bind(account)
            .fetch_optional(&state.db)
            .await
            .map_err(|_| ApiError::Internal)?;
    if owns.is_none() {
        return Err(ApiError::Forbidden);
    }
    let grants = sqlx::query_as::query_as("SELECT id,issuer_account_id,subject_account_id,device_id,capabilities,requires_local_confirmation,starts_at,expires_at,max_uses,uses,revoked_at,created_at FROM access_grants WHERE device_id=$1 ORDER BY created_at DESC").bind(id).fetch_all(&state.db).await.map_err(|_| ApiError::Internal)?;
    Ok(Json(grants))
}

fn temporary_credential(kind: &str) -> String {
    if kind == "password" {
        let mut bytes = [0u8; 9];
        OsRng.fill_bytes(&mut bytes);
        return URL_SAFE_NO_PAD.encode(bytes);
    }
    if kind == "one_time_code" {
        // Sixteen decimal digits remain easy to dictate while retaining
        // enough entropy for a short-lived, rate-limited verifier.
        const CODE_SPACE: u64 = 10_000_000_000_000_000;
        let rejection_limit = u64::MAX - (u64::MAX % CODE_SPACE);
        let mut bytes = [0u8; 8];
        loop {
            OsRng.fill_bytes(&mut bytes);
            let value = u64::from_be_bytes(bytes);
            if value < rejection_limit {
                return format!("{:016}", value % CODE_SPACE);
            }
        }
    }
    opaque_token()
}

// Old v1 clients require a date and an integer. These projections are for JSON
// only; authorization and session TTLs always use the actual database limits.
fn v1_credential_expiry(expiry: Option<DateTime<Utc>>) -> DateTime<Utc> {
    expiry.unwrap_or_else(|| DateTime::from_timestamp(253402300799, 0).expect("end of year 9999"))
}

fn temporary_session_expiry(expiry: Option<DateTime<Utc>>, now: DateTime<Utc>) -> DateTime<Utc> {
    let deadline = now + Duration::minutes(5);
    expiry.map_or(deadline, |limit| limit.min(deadline))
}

fn validate_credential_limits(
    input: &CreateTemporaryAccessRequest,
    now: DateTime<Utc>,
) -> ApiResult<()> {
    let security_code = input.kind == "security_code";
    if input.until_revoked {
        if security_code
            && input.capabilities == ["device.connect"]
            && input.expires_at.is_none()
            && input.max_uses.is_none()
        {
            return Ok(());
        }
        return Err(ApiError::BadRequest(
            "until_revoked requires a device.connect-only security code without finite limits",
        ));
    }
    let (Some(expiry), Some(limit)) = (input.expires_at, input.max_uses) else {
        return Err(ApiError::BadRequest(
            "finite credentials require expiry and use limit",
        ));
    };
    let max_expiry = if security_code {
        Duration::days(365)
    } else {
        Duration::hours(24)
    };
    let max_allowed_uses = if security_code { 1_000_000 } else { 100 };
    if expiry <= now
        || expiry > now + max_expiry
        || !(1..=max_allowed_uses).contains(&limit)
        || (input.kind == "one_time_code" && limit != 1)
    {
        return Err(ApiError::BadRequest("invalid access expiry or use limit"));
    }
    if input.kind == "password"
        && input
            .capabilities
            .iter()
            .any(|capability| capability == "device.connect")
        && limit != 1
    {
        return Err(ApiError::BadRequest(
            "device connection passwords must be single use",
        ));
    }
    Ok(())
}

async fn create_temporary_access(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<CreateTemporaryAccessRequest>,
) -> ApiResult<Json<TemporaryAccessCreated>> {
    let owner = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, owner).await?;
    if !matches!(
        input.kind.as_str(),
        "password" | "one_time_code" | "security_code"
    ) {
        return Err(ApiError::BadRequest(
            "kind must be password, one_time_code or security_code",
        ));
    }
    let purpose = input.purpose.trim();
    if purpose.is_empty() || purpose.len() > 160 {
        return Err(ApiError::BadRequest("purpose must be 1-160 bytes"));
    }
    let security_code = input.kind == "security_code";
    validate_credential_limits(&input, Utc::now())?;
    if security_code
        && input.credential.as_ref().is_none_or(|value| {
            value.len() < 8 || value.len() > 128 || value.contains(['\n', '\r', '\0'])
        })
    {
        return Err(ApiError::BadRequest(
            "security code must contain 8-128 bytes",
        ));
    }
    if !security_code && input.credential.is_some() {
        return Err(ApiError::BadRequest(
            "only security codes accept a custom credential",
        ));
    }
    validate_capabilities(&input.capabilities)?;
    validate_device_id(&id)?;
    let identity = primary_device::Identity::for_target(&headers, &id)?;
    let credential = input
        .credential
        .clone()
        .unwrap_or_else(|| temporary_credential(&input.kind));
    let access_id = Uuid::new_v4();
    let capabilities = serde_json::to_value(&input.capabilities).map_err(|_| ApiError::Internal)?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    // An account bearer cannot mint a target-approved code for another installation.
    // Serialize issuance and rotation with lifecycle changes to the issuing target.
    let rows = primary_device::Installations::lock(&mut tx, owner, Some(identity), &id).await?;
    let issuer_epoch = rows.authenticated(owner, identity)?.epoch();
    primary_device::require_live_account_session(&mut tx, owner, &headers).await?;
    let rotate_device_credential = security_code
        || (input.kind == "password"
            && input
                .capabilities
                .iter()
                .any(|capability| capability == "device.connect"));
    if rotate_device_credential {
        sqlx::query::query("UPDATE device_temporary_access SET revoked_at=now() WHERE device_id=$1 AND kind=$2 AND revoked_at IS NULL AND ($2='security_code' OR capabilities @> '[\"device.connect\"]'::jsonb)")
            .bind(&id).bind(&input.kind).execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
        sqlx::query::query("UPDATE direct_ctun_sessions s SET revoked_at=now() FROM device_temporary_access a WHERE s.temporary_access_id=a.id AND a.device_id=$1 AND a.kind=$2 AND a.revoked_at IS NOT NULL AND s.revoked_at IS NULL")
            .bind(&id).bind(&input.kind).execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    }
    let access: TemporaryAccess = sqlx::query_as::query_as(
        "INSERT INTO device_temporary_access(id,device_id,created_by_account_id,verifier,kind,purpose,capabilities,expires_at,max_uses,issuer_installation_epoch) \
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) \
         RETURNING id,device_id,kind,purpose,capabilities,expires_at,max_uses,uses,revoked_at,created_at",
    )
    .bind(access_id)
    .bind(&id)
    .bind(owner)
    .bind(hash_secret(&credential)?)
    .bind(&input.kind)
    .bind(purpose)
    .bind(capabilities)
    .bind(input.expires_at)
    .bind(input.max_uses)
    .bind(issuer_epoch)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    audit_tx(
        &mut tx,
        Some(owner),
        Some(&id),
        "temporary_access.created",
        json!({"access_id": access_id, "kind": input.kind, "purpose": purpose, "capabilities": input.capabilities, "expires_at": input.expires_at, "max_uses": input.max_uses}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    if rotate_device_credential {
        notify_direct_revocations(&state, &id).await;
    }
    Ok(Json(TemporaryAccessCreated { access, credential }))
}

/// Password-free invitation. This creates no standing grant: the endpoint
/// must acknowledge this exact connection with its installation proof.
async fn create_device_invitation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<DeviceInvitationRequest>,
) -> ApiResult<Json<DeviceInvitationCreated>> {
    let actor = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, actor).await?;
    validate_device_id(&input.device_id)?;
    rate_limit(
        &state.db,
        "device-invitation",
        &actor.to_string(),
        10,
        Duration::minutes(5),
    )
    .await?;
    let active: Option<(String,)> =
        sqlx::query_as::query_as("SELECT id FROM devices WHERE id=$1 AND status='active'")
            .bind(&input.device_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|_| ApiError::Internal)?;
    if active.is_none() {
        return Err(ApiError::NotFound);
    }
    let credential = opaque_token();
    let access: TemporaryAccess = sqlx::query_as::query_as("INSERT INTO device_temporary_access(id,device_id,created_by_account_id,verifier,kind,purpose,capabilities,expires_at,max_uses) VALUES($1,$2,$3,$4,'invitation','Device invitation','[\"device.connect\"]'::jsonb,now()+interval '5 minutes',1) RETURNING id,device_id,kind,purpose,capabilities,expires_at,max_uses,uses,revoked_at,created_at")
        .bind(Uuid::new_v4()).bind(&input.device_id).bind(actor).bind(hash_secret(&credential)?).fetch_one(&state.db).await.map_err(|_| ApiError::Internal)?;
    audit(
        &state.db,
        Some(actor),
        Some(&input.device_id),
        "device.invitation_created",
        json!({"access_id":access.id}),
    )
    .await?;
    Ok(Json(DeviceInvitationCreated {
        invitation: TemporaryAccessCreated { access, credential },
        supports_explicit_target_confirmation: true,
    }))
}

async fn list_temporary_access(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Vec<TemporaryAccess>>> {
    let owner = authenticated_account(&state.db, &headers).await?;
    let owns: Option<(String,)> =
        sqlx::query_as::query_as("SELECT id FROM devices WHERE id=$1 AND owner_account_id=$2")
            .bind(&id)
            .bind(owner)
            .fetch_optional(&state.db)
            .await
            .map_err(|_| ApiError::Internal)?;
    if owns.is_none() {
        return Err(ApiError::Forbidden);
    }
    let accesses = sqlx::query_as::query_as(
        "SELECT id,device_id,kind,purpose,capabilities,expires_at,max_uses,uses,revoked_at,created_at \
         FROM device_temporary_access WHERE device_id=$1 ORDER BY created_at DESC",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    Ok(Json(accesses))
}

async fn revoke_temporary_access(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((device_id, access_id)): Path<(String, Uuid)>,
) -> ApiResult<StatusCode> {
    let owner = authenticated_account(&state.db, &headers).await?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let device = sqlx::query_scalar::query_scalar::<_, String>(
        "SELECT id FROM devices WHERE id=$1 AND owner_account_id=$2 FOR UPDATE",
    )
    .bind(&device_id)
    .bind(owner)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    if device.is_none() {
        return Err(ApiError::NotFound);
    }
    let changed = sqlx::query::query(
        "UPDATE device_temporary_access a SET revoked_at=COALESCE(revoked_at,now()) \
         FROM devices d WHERE a.id=$1 AND a.device_id=$2 AND d.id=a.device_id \
         AND d.owner_account_id=$3 AND a.revoked_at IS NULL",
    )
    .bind(access_id)
    .bind(&device_id)
    .bind(owner)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    if changed.rows_affected() != 1 {
        return Err(ApiError::NotFound);
    }
    sqlx::query::query(
        "UPDATE direct_ctun_sessions SET revoked_at=COALESCE(revoked_at,now()) WHERE temporary_access_id=$1 AND revoked_at IS NULL",
    )
    .bind(access_id)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    audit_tx(
        &mut tx,
        Some(owner),
        Some(&device_id),
        "temporary_access.revoked",
        json!({"access_id": access_id}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    notify_direct_revocations(&state, &device_id).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn verify_temporary_access(
    State(state): State<AppState>,
    Json(input): Json<VerifyTemporaryAccessRequest>,
) -> ApiResult<Json<VerifyTemporaryAccessResponse>> {
    validate_device_id(&input.device_id)?;
    validate_capability(&input.capability)?;
    if !(8..=256).contains(&input.credential.len()) {
        return Err(ApiError::CredentialUnauthorized);
    }
    rate_limit(
        &state.db,
        "temporary-access-verify",
        &input.device_id,
        20,
        Duration::minutes(15),
    )
    .await?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let epoch: i64 = sqlx::query_scalar::query_scalar(
        "SELECT installation_epoch FROM devices WHERE id=$1 AND status='active' FOR UPDATE",
    )
    .bind(&input.device_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?
    .ok_or(ApiError::CredentialUnauthorized)?;
    let candidates: Vec<TemporaryAccessCandidate> = sqlx::query_as::query_as(
        "SELECT id,verifier,capabilities,expires_at,max_uses,uses,reserved_uses,kind,issuer_installation_epoch \
         FROM device_temporary_access WHERE device_id=$1 AND revoked_at IS NULL \
           AND (expires_at IS NULL OR expires_at>clock_timestamp()) AND issuer_installation_epoch=$2 FOR UPDATE",
    )
    .bind(&input.device_id)
    .bind(epoch)
    .fetch_all(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let Some(TemporaryAccessCandidate {
        id: access_id,
        expires_at,
        max_uses,
        uses,
        ..
    }) = candidates
        .into_iter()
        .find(|candidate| candidate.matches(&input.capability, &input.credential))
    else {
        return Err(ApiError::CredentialUnauthorized);
    };
    let updated = sqlx::query::query(
        "UPDATE device_temporary_access SET uses=uses+CASE WHEN max_uses IS NULL THEN 0 ELSE 1 END WHERE id=$1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>now()) AND (max_uses IS NULL OR uses+reserved_uses<max_uses)",
    )
    .bind(access_id)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    if updated.rows_affected() != 1 {
        return Err(ApiError::CredentialUnauthorized);
    }
    audit_tx(
        &mut tx,
        None,
        Some(&input.device_id),
        "temporary_access.verified",
        json!({"access_id": access_id, "capability": input.capability, "remaining_uses": max_uses.map(|limit| limit - uses - 1)}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(Json(VerifyTemporaryAccessResponse {
        access_id,
        capability: input.capability,
        until_revoked: expires_at.is_none(),
        remaining_uses: max_uses.map_or(i32::MAX, |limit| limit - uses - 1),
        expires_at: v1_credential_expiry(expires_at),
    }))
}

fn connection_session_expiry(
    capability: &str,
    credential_kind: &str,
    access_expiry: Option<DateTime<Utc>>,
    approval_expiry: Option<DateTime<Utc>>,
    extended_deadline_supported: bool,
    now: DateTime<Utc>,
) -> DateTime<Utc> {
    // Invitations expire for admission, not after the target accepts this session.
    let access_expiry = if credential_kind == "invitation" && capability == "device.connect" {
        None
    } else {
        access_expiry
    };
    let deadline = access_expiry.into_iter().chain(approval_expiry).min();
    if capability == "device.connect"
        && matches!(credential_kind, "invitation" | "security_code")
        && deadline.is_none()
    {
        v1_credential_expiry(None)
    } else if let Some(deadline) =
        deadline.filter(|_| capability == "device.connect" && extended_deadline_supported)
    {
        deadline.min(now + Duration::hours(24))
    } else {
        // Older receivers allow finite direct offers only in the short window.
        temporary_session_expiry(deadline, now)
    }
}

fn temporary_session_wire_expiry(
    capability: &str,
    session_expiry: DateTime<Utc>,
    supports_finite: bool,
) -> Option<DateTime<Utc>> {
    (capability == "device.connect"
        && (supports_finite || session_expiry == v1_credential_expiry(None)))
    .then_some(session_expiry)
}

fn requested_connection_tool(tool: Option<&str>) -> Option<&'static str> {
    match tool? {
        "desktop" => Some("desktop"),
        "view" => Some("view"),
        "files" => Some("files"),
        "terminal" => Some("terminal"),
        "proxy" => Some("proxy"),
        "forward" => Some("forward"),
        "usb" => Some("usb"),
        "camera" => Some("camera"),
        "mirror" => Some("mirror"),
        "microphone" => Some("microphone"),
        "voice" => Some("voice"),
        // 透传 AI 工具分享与 aix-control MCP 透传标识，确保被控端能识别并自动配对对应权限。
        "ai" => Some("ai"),
        "ai_share" => Some("ai_share"),
        "aix_control" => Some("aix_control"),
        "control_mcp" => Some("control_mcp"),
        _ => None,
    }
}

fn validate_temporary_credential_hint(credential_kind: Option<&str>) -> ApiResult<()> {
    if !matches!(
        credential_kind,
        None | Some("auto" | "security_code" | "password" | "one_time_code" | "invitation")
    ) {
        return Err(ApiError::BadRequest("invalid credential kind"));
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum TemporaryAdmission {
    PrimaryApproval,
    LocalConfirmation,
    VerifiedCode,
}

fn temporary_admission(
    credential_kind: &str,
    issuer_epoch: Option<i64>,
    target_epoch: i64,
    require_same_account: bool,
    same_account: bool,
) -> ApiResult<TemporaryAdmission> {
    match credential_kind {
        "invitation" if !require_same_account => Ok(TemporaryAdmission::LocalConfirmation),
        "invitation" if same_account => Ok(TemporaryAdmission::PrimaryApproval),
        "invitation" => Err(ApiError::Forbidden),
        "security_code" | "password" | "one_time_code" if issuer_epoch == Some(target_epoch) => {
            Ok(TemporaryAdmission::VerifiedCode)
        }
        "security_code" | "password" | "one_time_code" => {
            Err(ApiError::ConnectionConflict("credential_reissue_required"))
        }
        _ => Err(ApiError::CredentialUnauthorized),
    }
}

/// 防止客户端在 `/v1/temporary-access/connect` 等待被控端/主设备确认期间中止 HTTP 请求，
/// 导致 Axum 直接 drop handler Future 而跳过 `settle_temporary_connection`、泄漏 `reserved_uses`、
/// 残留主设备单次审批条目或遗漏向被控端发送 `direct_revoke`。
struct PendingTemporaryConnectionGuard {
    db: PgPool,
    signaling: SignalingHub,
    device_id: String,
    account: Option<Uuid>,
    dual_confirmation: bool,
    access_id: Uuid,
    direct_session_id: Uuid,
    queued_connection: Option<Uuid>,
    armed: bool,
}

impl Drop for PendingTemporaryConnectionGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let db = self.db.clone();
        let signaling = self.signaling.clone();
        let device_id = self.device_id.clone();
        let account = self.account;
        let dual_confirmation = self.dual_confirmation;
        let access_id = self.access_id;
        let direct_session_id = self.direct_session_id;
        let queued_connection = self.queued_connection;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Some(connection) = queued_connection {
                    signaling
                        .inner
                        .lock()
                        .await
                        .direct_offer_acks
                        .remove(&(connection, direct_session_id));
                    let _ = signaling
                        .send_device_for_connection(
                            &device_id,
                            connection,
                            json!({"type":"direct_revoke","direct_session_id":direct_session_id}),
                        )
                        .await;
                }
                let _ = settle_temporary_connection(
                    &db,
                    &device_id,
                    account,
                    dual_confirmation,
                    access_id,
                    direct_session_id,
                    None,
                )
                .await;
            });
        }
    }
}

/// Consume a use only after the authenticated target acknowledges this exact session.
async fn connect_temporary_access(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<TemporaryDirectConnectionRequest>,
) -> ApiResult<Json<DeviceEndpointAdvertisement>> {
    let actor = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, actor).await?;
    validate_device_id(&input.device_id)?;
    validate_capability(&input.capability)?;
    validate_nonce(&input.nonce)?;
    if !(8..=256).contains(&input.credential.len()) {
        return Err(ApiError::CredentialUnauthorized);
    }
    rate_limit(
        &state.db,
        "temporary-access-connect",
        &input.device_id,
        20,
        Duration::minutes(15),
    )
    .await?;

    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let identity = primary_device::Identity::from_headers(&headers);
    let installations =
        primary_device::Installations::lock(&mut tx, actor, identity, &input.device_id).await?;
    let target = installations.target(&input.device_id)?;
    let owner_account_id = target.owner();
    let same_account = owner_account_id == Some(actor);
    validate_temporary_credential_hint(input.credential_kind.as_deref())?;

    // The target row lock serializes credential mutations. Verify the credential
    // before choosing governance, then take the account lock before reservation.
    let candidates: Vec<TemporaryAccessCandidate> = sqlx::query_as::query_as(
        "SELECT a.id,a.verifier,a.capabilities,a.expires_at,a.max_uses,a.uses,a.reserved_uses,a.kind,a.issuer_installation_epoch \
             FROM device_temporary_access a \
             WHERE a.device_id=$1 AND a.revoked_at IS NULL AND (a.expires_at IS NULL OR a.expires_at>clock_timestamp()) \
               AND ($2::text IS NULL OR a.kind=$2 OR ($2='auto' AND a.kind IN ('security_code','password','one_time_code'))) \
               AND (a.kind <> 'invitation' OR a.created_by_account_id = $3) \
             ORDER BY (a.kind='password') DESC, (a.kind='one_time_code') DESC",
    )
    .bind(&input.device_id)
    .bind(input.credential_kind.as_deref())
    .bind(actor)
    .fetch_all(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let Some(TemporaryAccessCandidate {
        id: access_id,
        expires_at: access_expires_at,
        kind: credential_kind,
        issuer_installation_epoch,
        ..
    }) = candidates
        .into_iter()
        .find(|candidate| candidate.matches(&input.capability, &input.credential))
    else {
        return Err(ApiError::CredentialUnauthorized);
    };

    let admission = temporary_admission(
        &credential_kind,
        issuer_installation_epoch,
        target.epoch(),
        input.require_same_account,
        same_account,
    )?;
    let mut requested_tool = requested_connection_tool(input.requested_tool.as_deref());
    let binding = if admission == TemporaryAdmission::PrimaryApproval {
        let scope = primary_device::scope(&input.capability, input.requested_tool.as_deref())?;
        requested_tool = scope.requested_tool;
        Some(
            primary_device::authorize(&mut tx, actor, &installations, identity, target, &scope)
                .await?,
        )
    } else {
        None
    };
    primary_device::require_live_account_session(&mut tx, actor, &headers).await?;

    let direct_session_id = Uuid::new_v4();
    let approval_expiry = binding.as_ref().and_then(|binding| binding.approved_until);
    let extended_deadline_supported = input.capability == "device.connect"
        && input.supports_finite_session_expiry
        && (access_expires_at.is_some() || approval_expiry.is_some())
        && state
            .signaling
            .supports_finite_session_expiry(&input.device_id)
            .await;
    let now = Utc::now();
    let session_expires = connection_session_expiry(
        &input.capability,
        &credential_kind,
        access_expires_at,
        approval_expiry,
        extended_deadline_supported,
        now,
    );
    let needs_extended_deadline = session_expires != v1_credential_expiry(None)
        && session_expires > temporary_session_expiry(None, now);
    let mut endpoint: DeviceEndpointAdvertisement = sqlx::query_as::query_as(
        "SELECT $2 AS direct_session_id,$4 AS authorization_id,CASE WHEN cardinality(candidates)>0 THEN candidates[1] ELSE candidate END AS candidate,CASE WHEN cardinality(candidates)>0 THEN candidates ELSE ARRAY[candidate] END AS candidates,certificate_der_b64,certificate_fingerprint,LEAST(expires_at,$3) AS expires_at,relay_candidate,relay_route,turn_candidate,relay_node_id FROM device_endpoint_advertisements WHERE device_id=$1 AND expires_at>now()",
    )
    .bind(&input.device_id)
    .bind(direct_session_id)
    .bind(session_expires)
    .bind(access_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?
    .ok_or(ApiError::ConnectionConflict("device_not_ready"))?;

    let updated = sqlx::query::query(
        "UPDATE device_temporary_access SET reserved_uses=reserved_uses+1 WHERE id=$1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>clock_timestamp()) AND (max_uses IS NULL OR uses+reserved_uses<max_uses)",
    )
    .bind(access_id)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    if updated.rows_affected() != 1 {
        return Err(ApiError::CredentialUnauthorized);
    }
    sqlx::query::query(
        "INSERT INTO direct_ctun_sessions(id,access_grant_id,temporary_access_id,device_id,capability,nonce_hash,expires_at,           controller_account_id,controller_device_id,controller_epoch,controlled_epoch,primary_generation,primary_request_id,primary_requested_tool)          VALUES($1,NULL,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
    )
    .bind(direct_session_id)
    .bind(access_id)
    .bind(&input.device_id)
    .bind(&input.capability)
    .bind(token_hash(&input.nonce))
    .bind(session_expires)
    .bind(binding.as_ref().map(|binding| binding.account))
    .bind(binding.as_ref().map(|binding| &binding.source_id))
    .bind(binding.as_ref().map(|binding| binding.source_epoch))
    .bind(binding.as_ref().map(|binding| binding.target_epoch))
    .bind(binding.as_ref().and_then(|binding| binding.generation))
    .bind(binding.as_ref().and_then(|binding| binding.request_id))
    .bind(requested_tool)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;

    endpoint.session_expires_at = temporary_session_wire_expiry(
        &input.capability,
        session_expires,
        input.supports_finite_session_expiry,
    );
    decorate_endpoint(&state, &mut endpoint).await?;
    // Older clients use requester/owner identity as authorization, including CLI
    // receivers that compare the requester against their locally cached owner.
    // Carry the manual requester's identity separately for display only.
    let manual_confirmation = admission == TemporaryAdmission::LocalConfirmation;
    let offer_expires_at = if input.capability == "device.connect" {
        session_expires
    } else {
        endpoint.expires_at
    };
    let accept_by = (Utc::now() + DIRECT_OFFER_ACK_TIMEOUT)
        .min(offer_expires_at)
        .min(access_expires_at.unwrap_or(offer_expires_at));
    let invitation = if manual_confirmation && same_account {
        primary_device::queue_invitation(
            &mut tx,
            actor,
            &installations,
            identity,
            target,
            direct_session_id,
            accept_by,
        ).await?
    } else {
        None
    };
    let dual_confirmation = invitation.is_some();
    let remember = invitation.as_ref().filter(|invitation| {
        invitation.source_id != input.device_id
            && primary_device::can_remember_tool(&input.capability, requested_tool)
    });
    tx.commit().await.map_err(|_| ApiError::Internal)?;

    let settle_account = if dual_confirmation {
        Some(actor)
    } else {
        binding.as_ref().map(|binding| binding.account)
    };
    let mut cleanup_guard = PendingTemporaryConnectionGuard {
        db: state.db.clone(),
        signaling: state.signaling.clone(),
        device_id: input.device_id.clone(),
        account: settle_account,
        dual_confirmation,
        access_id,
        direct_session_id,
        queued_connection: None,
        armed: true,
    };

    let queued = dispatch_direct_offer(
        state.db.begin().await.map_err(|_| ApiError::Internal)?,
        &input.device_id,
        direct_session_id,
        state.signaling.queue_direct_offer_with_deadline_support(
            &input.device_id,
            direct_session_id,
            json!({
                "type":"direct_offer",
                "direct_session_id":direct_session_id,
                "access_grant_id":access_id,
                "capability":input.capability,
                "nonce":input.nonce,
                "expires_at":offer_expires_at,
                "accept_by":accept_by,
                "requires_local_confirmation":true,
                "requester_account_id":(!manual_confirmation).then_some(actor),
                "manual_requester_account_id":manual_confirmation.then_some(actor),
                "primary_can_approve":invitation.as_ref().is_some_and(|i| i.primary_can_approve),
                "remember_device_id":remember.map(|i| &i.source_id),
                "remember_device_name":remember.map(|i| &i.source_name),
                "owner_account_id":owner_account_id.filter(|_| !manual_confirmation),
                "same_account":!manual_confirmation && same_account,
                "credential_kind":credential_kind,
                "requested_tool": requested_tool
            }),
            needs_extended_deadline,
        ),
    )
    .await?
    .and_then(Result::ok);
    let queued_connection = queued.as_ref().map(|(connection, _)| *connection);
    cleanup_guard.queued_connection = queued_connection;
    let acknowledged = match queued {
        Some(queued) => {
            let connection = queued.0;
            let remaining = (accept_by - Utc::now()).to_std().unwrap_or_default();
            let target_ack = async {
                state
                    .signaling
                    .wait_for_direct_offer(queued, direct_session_id, remaining)
                    .await
                    .map_err(|_| ())
            };
            let accepted = if dual_confirmation {
                // A target ACK already proves local consent and installation. If the
                // primary approves first, ask this exact receiver to install the offer
                // without a second prompt. Never release credentials without its ACK.
                tokio::pin!(target_ack);
                let race = async {
                    tokio::select! {
                        ack = &mut target_ack => ack,
                        decision = primary_device::wait_invitation(&state.db, direct_session_id) => {
                            decision?;
                            if !state.signaling.send_device_for_connection(
                                &input.device_id, connection,
                                json!({"type":"primary_invitation_approved","direct_session_id":direct_session_id}),
                            ).await {
                                return Err(());
                            }
                            target_ack.await
                        }
                    }
                };
                let result = tokio::time::timeout(remaining, race).await;
                // A primary refusal can cancel the target future before its timeout cleanup.
                state
                    .signaling
                    .inner
                    .lock()
                    .await
                    .direct_offer_acks
                    .remove(&(connection, direct_session_id));
                result.ok().and_then(Result::ok)
            } else {
                target_ack.await.ok()
            };
            accepted.filter(|decision| {
                Utc::now() < accept_by && (*decision == OfferConsent::Once || remember.is_some())
            })
        }
        None => None,
    };
    let admitted = settle_temporary_connection(
        &state.db,
        &input.device_id,
        settle_account,
        dual_confirmation,
        access_id,
        direct_session_id,
        acknowledged,
    )
    .await?;
    if !admitted {
        if let Some(connection) = queued_connection {
            let _ = state
                .signaling
                .send_device_for_connection(
                    &input.device_id,
                    connection,
                    json!({"type":"direct_revoke","direct_session_id":direct_session_id}),
                )
                .await;
        }
        cleanup_guard.armed = false;
        return Err(ApiError::ConnectionConflict(
            if queued_connection.is_none() {
                "device_offline"
            } else {
                "connection_not_accepted"
            },
        ));
    }
    cleanup_guard.armed = false;
    audit(
        &state.db,
        Some(actor),
        Some(&input.device_id),
        "temporary_access.connected",
        json!({"access_id":access_id,"capability":input.capability,"authenticated":true}),
    )
    .await?;
    endpoint.credential_kind = Some(credential_kind);
    Ok(Json(endpoint))
}

// Match device lifecycle and temporary-credential revocation's lock order. The
// ACK alone cannot consume a use after primary revocation or a generation switch.
async fn settle_temporary_connection(
    db: &PgPool,
    device: &str,
    account: Option<Uuid>,
    dual_confirmation: bool,
    access: Uuid,
    session: Uuid,
    acknowledged: Option<OfferConsent>,
) -> ApiResult<bool> {
    let mut tx = db.begin().await.map_err(|_| ApiError::Internal)?;
    let target: Option<(bool, i64)> = sqlx::query_as::query_as(
        "SELECT status='active',installation_epoch FROM devices WHERE id=$1 FOR UPDATE",
    )
    .bind(device)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    if let Some(account) = account {
        primary_device::lock_account(&mut tx, account).await?;
    }
    let credential_active: Option<bool> = sqlx::query_scalar::query_scalar(
        "SELECT revoked_at IS NULL AND reserved_uses>0 AND (expires_at IS NULL OR expires_at>clock_timestamp()) \
           AND (kind='invitation' OR issuer_installation_epoch IS NOT DISTINCT FROM $2) \
         FROM device_temporary_access WHERE id=$1 FOR UPDATE",
    ).bind(access).bind(target.map(|(_, epoch)| epoch)).fetch_optional(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    let session_active: Option<bool> = sqlx::query_scalar::query_scalar(
        "SELECT revoked_at IS NULL AND expires_at>clock_timestamp() FROM direct_ctun_sessions \
         WHERE id=$1 AND device_id=$2 AND temporary_access_id=$3 FOR UPDATE",
    )
    .bind(session)
    .bind(device)
    .bind(access)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let active = target.is_some_and(|(active, _)| active)
        && credential_active == Some(true)
        && session_active == Some(true);
    let admitted = if dual_confirmation && active && acknowledged == Some(OfferConsent::Always) {
        primary_device::remember_invitation(&mut tx, session).await?
    } else if dual_confirmation && active && acknowledged == Some(OfferConsent::Once) {
        let accepted: bool = sqlx::query_scalar::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM live_primary_invitations WHERE session_id=$1 AND accepted IS NOT FALSE)",
        ).bind(session).fetch_one(&mut *tx).await.map_err(|_| ApiError::Internal)?;
        accepted
    } else {
        active && !dual_confirmation && acknowledged == Some(OfferConsent::Once)
    };
    if dual_confirmation {
        sqlx::query::query("DELETE FROM primary_invitation_confirmations WHERE session_id=$1")
            .bind(session)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
    }
    sqlx::query::query(
        "UPDATE device_temporary_access SET reserved_uses=reserved_uses-1, \
           uses=uses+CASE WHEN $2 AND max_uses IS NOT NULL THEN 1 ELSE 0 END \
         WHERE id=$1 AND reserved_uses>0",
    )
    .bind(access)
    .bind(admitted)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    if !admitted {
        sqlx::query::query(
            "UPDATE direct_ctun_sessions SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL",
        )
        .bind(session)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    }
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(admitted)
}

async fn revoke_grant(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let actor = authenticated_account(&state.db, &headers).await?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let device = sqlx::query_scalar::query_scalar::<_, String>(
        "SELECT d.id FROM devices d JOIN access_grants g ON g.device_id=d.id          WHERE g.id=$1 AND d.owner_account_id=$2 FOR UPDATE OF d",
    ).bind(id).bind(actor).fetch_optional(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    if device.is_none() {
        return Err(ApiError::NotFound);
    }
    // The durable grant and every derived direct session change state in one
    // transaction. The target must never observe a successfully revoked grant
    // while an associated direct_ctun_sessions row remains active.
    let device: Option<(String,)> = sqlx::query_as::query_as("UPDATE access_grants g SET revoked_at=now() FROM devices d WHERE g.id=$1 AND d.id=g.device_id AND d.owner_account_id=$2 AND g.revoked_at IS NULL RETURNING g.device_id").bind(id).bind(actor).fetch_optional(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    let (device,) = device.ok_or(ApiError::NotFound)?;
    sqlx::query::query("UPDATE direct_ctun_sessions SET revoked_at=COALESCE(revoked_at,now()) WHERE access_grant_id=$1")
        .bind(id).execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    audit_tx(
        &mut tx,
        Some(actor),
        Some(&device),
        "grant.revoked",
        json!({"grant_id": id}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    notify_direct_revocations(&state, &device).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Allows either side of a durable grant to close its exact live direct
/// session. The grant itself remains unchanged; this only tears down the
/// derived session and notifies the target endpoint.
async fn revoke_direct_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let actor = authenticated_account(&state.db, &headers).await?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let device: Option<(String,)> = sqlx::query_as::query_as(
        "SELECT s.device_id FROM direct_ctun_sessions s \
         JOIN access_grants g ON g.id=s.access_grant_id \
         JOIN devices d ON d.id=s.device_id \
         WHERE s.id=$1 AND s.access_grant_id IS NOT NULL \
           AND (g.issuer_account_id=$2 OR g.subject_account_id=$2) \
           AND d.status IN ('active','isolated','suspended') FOR UPDATE OF d",
    )
    .bind(id)
    .bind(actor)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let Some((device,)) = device else {
        return Err(ApiError::NotFound);
    };
    sqlx::query::query(
        "UPDATE direct_ctun_sessions SET revoked_at=COALESCE(revoked_at,now()) WHERE id=$1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    audit_tx(
        &mut tx,
        Some(actor),
        Some(&device),
        "direct_session.revoked",
        json!({"direct_session_id":id}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    let _ = state
        .signaling
        .send_device(
            &device,
            json!({"type":"direct_revoke","direct_session_id":id}),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Inventory for a recipient.  This endpoint returns only grants for which
/// the caller is the subject; it does not turn a contact relationship into a
/// grant and it does not expose another owner's complete inventory.
async fn list_grants_shared_with_me(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<Grant>>> {
    let subject = authenticated_account(&state.db, &headers).await?;
    let grants = sqlx::query_as::query_as("SELECT id,issuer_account_id,subject_account_id,device_id,capabilities,requires_local_confirmation,starts_at,expires_at,max_uses,uses,revoked_at,created_at \
         FROM access_grants WHERE subject_account_id=$1 ORDER BY created_at DESC")
    .bind(subject)
    .fetch_all(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    Ok(Json(grants))
}

/// Inventory for an owner/issuer across all of their devices.
async fn list_grants_shared_by_me(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<Grant>>> {
    let owner = authenticated_account(&state.db, &headers).await?;
    let grants = sqlx::query_as::query_as("SELECT id,issuer_account_id,subject_account_id,device_id,capabilities,requires_local_confirmation,starts_at,expires_at,max_uses,uses,revoked_at,created_at \
         FROM access_grants WHERE issuer_account_id=$1 ORDER BY created_at DESC")
    .bind(owner)
    .fetch_all(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    Ok(Json(grants))
}

async fn create_contact_invitation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateContactInvitationRequest>,
) -> ApiResult<(StatusCode, Json<ContactInvitation>)> {
    let inviter = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, inviter).await?;
    if inviter == input.invitee_account_id {
        return Err(ApiError::BadRequest("cannot invite yourself"));
    }
    if input.expires_at <= Utc::now() || input.expires_at > Utc::now() + Duration::days(30) {
        return Err(ApiError::BadRequest("expires_at must be within 30 days"));
    }
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let invitee: Option<(Uuid,)> = sqlx::query_as::query_as(
        "SELECT id FROM accounts WHERE id=$1 AND email_verified_at IS NOT NULL",
    )
    .bind(input.invitee_account_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    if invitee.is_none() {
        return Err(ApiError::NotFound);
    }
    let blocked: Option<(Uuid,)> = sqlx::query_as::query_as("SELECT blocker_account_id FROM contact_blocks WHERE (blocker_account_id=$1 AND blocked_account_id=$2) OR (blocker_account_id=$2 AND blocked_account_id=$1) LIMIT 1")
    .bind(inviter)
    .bind(input.invitee_account_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    if blocked.is_some() {
        return Err(ApiError::Forbidden);
    }
    let already_contact: Option<(Uuid,)> = sqlx::query_as::query_as(
        "SELECT account_id FROM contacts WHERE account_id=$1 AND contact_account_id=$2",
    )
    .bind(inviter)
    .bind(input.invitee_account_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    if already_contact.is_some() {
        return Err(ApiError::Conflict);
    }
    // Expire stale invitations before checking the partial unique index.
    sqlx::query::query("UPDATE contact_invitations SET status='expired' WHERE status='pending' AND expires_at <= now()")
        .execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    let invitation: ContactInvitation = sqlx::query_as::query_as("INSERT INTO contact_invitations(id,inviter_account_id,invitee_account_id,expires_at) VALUES($1,$2,$3,$4) \
         RETURNING id,inviter_account_id,invitee_account_id,status,expires_at,accepted_at,created_at")
    .bind(Uuid::new_v4())
    .bind(inviter)
    .bind(input.invitee_account_id)
    .bind(input.expires_at)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| if is_unique(&error) { ApiError::Conflict } else { ApiError::Internal })?;
    // No note, group, e-mail, bearer token, or invitation content is audited.
    audit_tx(
        &mut tx,
        Some(inviter),
        None,
        "contact.invited",
        json!({"invitation_id": invitation.id}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok((StatusCode::CREATED, Json(invitation)))
}

async fn list_contact_invitations(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<ContactInvitation>>> {
    let account = authenticated_account(&state.db, &headers).await?;
    sqlx::query::query("UPDATE contact_invitations SET status='expired' WHERE status='pending' AND expires_at <= now()")
        .execute(&state.db).await.map_err(|_| ApiError::Internal)?;
    let invitations = sqlx::query_as::query_as("SELECT id,inviter_account_id,invitee_account_id,status,expires_at,accepted_at,created_at \
         FROM contact_invitations WHERE inviter_account_id=$1 OR invitee_account_id=$1 ORDER BY created_at DESC")
    .bind(account)
    .fetch_all(&state.db).await.map_err(|_| ApiError::Internal)?;
    Ok(Json(invitations))
}

async fn accept_contact_invitation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let invitee = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, invitee).await?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let invitation: Option<(Uuid,)> = sqlx::query_as::query_as(
        "UPDATE contact_invitations SET status='accepted',accepted_at=now() \
         WHERE id=$1 AND invitee_account_id=$2 AND status='pending' AND expires_at > now() \
         RETURNING inviter_account_id",
    )
    .bind(id)
    .bind(invitee)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let (inviter,) = invitation.ok_or(ApiError::NotFound)?;
    let blocked: Option<(Uuid,)> = sqlx::query_as::query_as("SELECT blocker_account_id FROM contact_blocks WHERE (blocker_account_id=$1 AND blocked_account_id=$2) OR (blocker_account_id=$2 AND blocked_account_id=$1) LIMIT 1").bind(inviter).bind(invitee).fetch_optional(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    if blocked.is_some() {
        return Err(ApiError::Forbidden);
    }
    for (account, contact) in [(inviter, invitee), (invitee, inviter)] {
        sqlx::query::query("INSERT INTO contacts(account_id,contact_account_id) VALUES($1,$2) ON CONFLICT DO NOTHING")
            .bind(account).bind(contact).execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    }
    audit_tx(
        &mut tx,
        Some(invitee),
        None,
        "contact.accepted",
        json!({"invitation_id": id}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn block_contact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<ContactAccountRequest>,
) -> ApiResult<StatusCode> {
    let blocker = authenticated_account(&state.db, &headers).await?;
    if blocker == input.account_id {
        return Err(ApiError::BadRequest("cannot block yourself"));
    }
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let exists: Option<(Uuid,)> = sqlx::query_as::query_as("SELECT id FROM accounts WHERE id=$1")
        .bind(input.account_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    if exists.is_none() {
        return Err(ApiError::NotFound);
    }
    sqlx::query::query("INSERT INTO contact_blocks(blocker_account_id,blocked_account_id) VALUES($1,$2) ON CONFLICT DO NOTHING")
        .bind(blocker).bind(input.account_id).execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    sqlx::query::query("DELETE FROM contacts WHERE (account_id=$1 AND contact_account_id=$2) OR (account_id=$2 AND contact_account_id=$1)")
        .bind(blocker).bind(input.account_id).execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    sqlx::query::query("UPDATE contact_invitations SET status='blocked' WHERE status='pending' AND ((inviter_account_id=$1 AND invitee_account_id=$2) OR (inviter_account_id=$2 AND invitee_account_id=$1))")
        .bind(blocker).bind(input.account_id).execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    audit_tx(
        &mut tx,
        Some(blocker),
        None,
        "contact.blocked",
        json!({"account_id": input.account_id}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn unblock_contact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<ContactAccountRequest>,
) -> ApiResult<StatusCode> {
    let blocker = authenticated_account(&state.db, &headers).await?;
    let result = sqlx::query::query(
        "DELETE FROM contact_blocks WHERE blocker_account_id=$1 AND blocked_account_id=$2",
    )
    .bind(blocker)
    .bind(input.account_id)
    .execute(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    if result.rows_affected() != 1 {
        return Err(ApiError::NotFound);
    }
    audit(
        &state.db,
        Some(blocker),
        None,
        "contact.unblocked",
        json!({"account_id": input.account_id}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_contacts(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<Contact>>> {
    let account = authenticated_account(&state.db, &headers).await?;
    let contacts = sqlx::query_as::query_as("SELECT account_id,contact_account_id,note,group_name,created_at FROM contacts WHERE account_id=$1 ORDER BY group_name,created_at DESC")
        .bind(account).fetch_all(&state.db).await.map_err(|_| ApiError::Internal)?;
    Ok(Json(contacts))
}

async fn update_contact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(contact): Path<Uuid>,
    Json(input): Json<UpdateContactRequest>,
) -> ApiResult<Json<Contact>> {
    let account = authenticated_account(&state.db, &headers).await?;
    if input.note.is_none() && input.group_name.is_none() {
        return Err(ApiError::BadRequest("provide note or group_name"));
    }
    let has_note = input.note.is_some();
    let has_group_name = input.group_name.is_some();
    let note = input.note.unwrap_or(None).unwrap_or_default();
    let group_name = input.group_name.unwrap_or(None).unwrap_or_default();
    if note.len() > 500 {
        return Err(ApiError::BadRequest("note is too long"));
    }
    if group_name.len() > 80 {
        return Err(ApiError::BadRequest("group_name is too long"));
    }
    let row: Option<Contact> = sqlx::query_as::query_as("UPDATE contacts SET note=CASE WHEN $3 THEN $4 ELSE note END, group_name=CASE WHEN $5 THEN $6 ELSE group_name END \
         WHERE account_id=$1 AND contact_account_id=$2 RETURNING account_id,contact_account_id,note,group_name,created_at").bind(account).bind(contact).bind(has_note).bind(note).bind(has_group_name).bind(group_name)
        .fetch_optional(&state.db).await.map_err(|_| ApiError::Internal)?;
    let row = row.ok_or(ApiError::NotFound)?;
    // Notes and groups are private metadata and must never enter audit_events.
    audit(
        &state.db,
        Some(account),
        None,
        "contact.metadata_updated",
        json!({"contact_account_id": contact}),
    )
    .await?;
    Ok(Json(row))
}

/// Exchanges one authorized durable-grant use for a short-lived, single-use
/// session artifact.  The durable grant is consumed in the same transaction
/// that persists the digest of the derived artifact, so concurrent requests
/// cannot exceed `max_uses`.
async fn issue_session_grant(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<IssueSessionGrantRequest>,
) -> ApiResult<Json<IssueSessionGrantResponse>> {
    let subject = authenticated_account(&state.db, &headers).await?;
    validate_device_id(&input.device_id)?;
    validate_remote_session_capability(&input.capability)?;
    validate_nonce(&input.nonce)?;
    let token = opaque_token();
    let expires_at = Utc::now() + Duration::minutes(5);
    let mut transaction = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    primary_device::require_cross_account(&mut transaction, subject, &input.device_id).await?;

    // UPDATE's predicate is the authorization decision. Keeping every mutable
    // predicate in this statement makes the `uses` increment atomic with
    // revoke/expiry/use-limit races. Confirmation-required grants are allowed
    // to reach the endpoint offer flow, but cannot become active until the
    // target's native decision is returned through the authenticated signal.
    let authorized: Option<(Uuid,)> = sqlx::query_as::query_as(
        "UPDATE access_grants AS g SET uses=g.uses+1 \
         FROM devices AS d \
         WHERE g.id=$1 AND g.subject_account_id=$2 AND g.device_id=$3 \
           AND g.device_id=d.id AND d.status='active' \
           AND g.revoked_at IS NULL AND g.starts_at <= now() AND g.expires_at > now() \
           AND (g.max_uses IS NULL OR g.uses < g.max_uses) \
           AND g.capabilities ? $4 \
         RETURNING g.id",
    )
    .bind(input.grant_id)
    .bind(subject)
    .bind(&input.device_id)
    .bind(&input.capability)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| ApiError::Internal)?;
    if authorized.is_none() {
        return Err(ApiError::Forbidden);
    }
    sqlx::query::query("INSERT INTO session_grants(token_hash,access_grant_id,subject_account_id,device_id,capability,nonce_hash,expires_at) \
         VALUES($1,$2,$3,$4,$5,$6,$7)")
    .bind(token_hash(&token))
    .bind(input.grant_id)
    .bind(subject)
    .bind(&input.device_id)
    .bind(&input.capability)
    .bind(token_hash(&input.nonce))
    .bind(expires_at)
    .execute(&mut *transaction)
    .await
    .map_err(|_| ApiError::Internal)?;
    audit_tx(
        &mut transaction,
        Some(subject),
        Some(&input.device_id),
        "session_grant.issued",
        json!({"grant_id": input.grant_id, "capability": input.capability}),
    )
    .await?;
    transaction.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(Json(IssueSessionGrantResponse {
        session_grant: token,
        expires_at,
    }))
}

/// Consumes an opaque session grant only for the authenticated subject and
/// its originally bound device/capability/nonce.  The join to the durable
/// grant makes revocation invalidate every unconsumed derived artifact.
async fn consume_session_grant(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<ConsumeSessionGrantRequest>,
) -> ApiResult<StatusCode> {
    let subject = authenticated_account(&state.db, &headers).await?;
    validate_device_id(&input.device_id)?;
    validate_remote_session_capability(&input.capability)?;
    validate_nonce(&input.nonce)?;
    if !is_opaque_token_shape(&input.session_grant) {
        return Err(ApiError::BadRequest("invalid session_grant"));
    }
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    primary_device::require_cross_account(&mut tx, subject, &input.device_id).await?;
    let consumed: Option<(Uuid,)> = sqlx::query_as::query_as(
        "UPDATE session_grants AS sg SET consumed_at=now() \
         FROM access_grants AS g, devices AS d \
         WHERE sg.token_hash=$1 AND sg.subject_account_id=$2 \
           AND sg.device_id=$3 AND sg.capability=$4 AND sg.nonce_hash=$5 \
           AND sg.consumed_at IS NULL AND sg.expires_at > now() \
           AND sg.access_grant_id=g.id AND g.revoked_at IS NULL AND g.starts_at <= now() AND g.expires_at > now() \
           AND g.device_id=d.id AND d.status='active' \
           AND NOT g.requires_local_confirmation \
         RETURNING sg.access_grant_id",
    )
    .bind(token_hash(&input.session_grant))
    .bind(subject)
    .bind(&input.device_id)
    .bind(&input.capability)
    .bind(token_hash(&input.nonce))
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let (access_grant_id,) = consumed.ok_or(ApiError::Forbidden)?;
    audit_tx(
        &mut tx,
        Some(subject),
        Some(&input.device_id),
        "session_grant.consumed",
        json!({"grant_id": access_grant_id, "capability": input.capability}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn issue_turn_credentials(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<TurnCredentialRequest>,
) -> ApiResult<Json<TurnCredentialResponse>> {
    let subject = authenticated_account(&state.db, &headers).await?;
    let turn = state.turn.as_ref().ok_or(ApiError::NotFound)?;
    validate_device_id(&input.device_id)?;
    validate_remote_session_capability(&input.capability)?;
    validate_nonce(&input.nonce)?;
    if !is_opaque_token_shape(&input.session_grant) {
        return Err(ApiError::BadRequest("invalid session_grant"));
    }
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    primary_device::require_cross_account(&mut tx, subject, &input.device_id).await?;
    let consumed: Option<(Uuid,)> = sqlx::query_as::query_as("UPDATE session_grants sg SET consumed_at=now() FROM access_grants g,devices d WHERE sg.token_hash=$1 AND sg.subject_account_id=$2 AND sg.device_id=$3 AND sg.capability=$4 AND sg.nonce_hash=$5 AND sg.consumed_at IS NULL AND sg.expires_at>now() AND sg.access_grant_id=g.id AND g.revoked_at IS NULL AND g.starts_at<=now() AND g.expires_at>now() AND g.device_id=d.id AND d.status='active' AND NOT g.requires_local_confirmation RETURNING sg.access_grant_id").bind(token_hash(&input.session_grant)).bind(subject).bind(&input.device_id).bind(&input.capability).bind(token_hash(&input.nonce)).fetch_optional(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    let (grant_id,) = consumed.ok_or(ApiError::Forbidden)?;
    let expires_at = Utc::now() + Duration::minutes(5);
    let username = format!("{}:{}", expires_at.timestamp(), Uuid::new_v4());
    // coturn `use-auth-secret` REST convention: HMAC-SHA1(username), then
    // regular RFC 4648 Base64 (not URL-safe Base64 and not SHA-256).
    let credential = turn_rest_credential(&turn.shared_secret, &username)?;
    audit_tx(
        &mut tx,
        Some(subject),
        Some(&input.device_id),
        "turn.credentials_issued",
        json!({"grant_id":grant_id,"capability":input.capability,"expires_at":expires_at}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(Json(TurnCredentialResponse {
        urls: vec![format!("turn:{}?transport=udp", turn.host)],
        username,
        credential,
        expires_at,
    }))
}

/// Issues TURN credentials for an already-confirmed temporary direct session.
/// The same temporary bearer, nonce, device, capability, and live session
/// must all match; this endpoint never consumes another temporary use.
async fn issue_temporary_turn_credentials(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<TemporaryTurnCredentialRequest>,
) -> ApiResult<Json<TurnCredentialResponse>> {
    let turn = state.turn.as_ref().ok_or(ApiError::NotFound)?;
    validate_device_id(&input.device_id)?;
    validate_remote_session_capability(&input.capability)?;
    validate_nonce(&input.nonce)?;
    if !(8..=256).contains(&input.credential.len()) {
        return Err(ApiError::CredentialUnauthorized);
    }
    rate_limit(
        &state.db,
        "temporary-access-turn",
        &input.device_id,
        20,
        Duration::minutes(15),
    )
    .await?;
    let row: Option<(Uuid, String, DateTime<Utc>)> = sqlx::query_as::query_as(
        "SELECT a.id,a.verifier,LEAST(s.expires_at,CASE WHEN a.kind<>'invitation' OR s.capability<>'device.connect' THEN a.expires_at END) \
         FROM direct_ctun_sessions s \
         JOIN device_temporary_access a ON a.id=s.temporary_access_id \
         JOIN devices d ON d.id=s.device_id \
         WHERE s.id=$1 AND s.device_id=$2 AND s.capability=$3 \
           AND s.nonce_hash=$4 AND s.access_grant_id IS NULL \
           AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp() \
           AND a.revoked_at IS NULL AND d.status='active' \
           AND (a.kind='invitation' OR a.issuer_installation_epoch=d.installation_epoch) \
           AND ((a.kind='invitation' AND s.capability='device.connect') OR a.expires_at IS NULL OR a.expires_at>clock_timestamp())",
    )
    .bind(input.direct_session_id)
    .bind(&input.device_id)
    .bind(&input.capability)
    .bind(token_hash(&input.nonce))
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    let Some((access_id, verifier, expires_at)) = row else {
        return Err(ApiError::Forbidden);
    };
    if !verify_secret(&input.credential, &verifier) {
        return Err(ApiError::Unauthorized);
    }
    let expires_at = std::cmp::min(expires_at, Utc::now() + Duration::minutes(5));
    let username = format!("{}:{}", expires_at.timestamp(), Uuid::new_v4());
    let credential = turn_rest_credential(&turn.shared_secret, &username)?;
    primary_device::renew(&state, &headers, input.direct_session_id, &input.device_id).await?;
    audit(
        &state.db,
        None,
        Some(&input.device_id),
        "temporary_access.turn_credentials_issued",
        json!({"access_id":access_id,"direct_session_id":input.direct_session_id,"capability":input.capability,"expires_at":expires_at}),
    )
    .await?;
    Ok(Json(TurnCredentialResponse {
        urls: vec![format!("turn:{}?transport=udp", turn.host)],
        username,
        credential,
        expires_at,
    }))
}

/// Idempotently closes a temporary direct session after native transport
/// negotiation fails or the caller stops. The bearer is checked against the
/// session's temporary access record, so an arbitrary session UUID cannot be
/// used to revoke another device's connection.
async fn disconnect_temporary_access(
    State(state): State<AppState>,
    Json(input): Json<TemporaryTurnCredentialRequest>,
) -> ApiResult<StatusCode> {
    validate_device_id(&input.device_id)?;
    validate_remote_session_capability(&input.capability)?;
    validate_nonce(&input.nonce)?;
    if !(8..=256).contains(&input.credential.len()) {
        return Err(ApiError::CredentialUnauthorized);
    }
    rate_limit(
        &state.db,
        "temporary-access-disconnect",
        &input.device_id,
        40,
        Duration::minutes(15),
    )
    .await?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let row: Option<(Uuid, String)> = sqlx::query_as::query_as(
        "SELECT a.id,a.verifier FROM direct_ctun_sessions s \
         JOIN device_temporary_access a ON a.id=s.temporary_access_id \
         WHERE s.id=$1 AND s.device_id=$2 AND s.capability=$3 \
           AND s.nonce_hash=$4 AND s.access_grant_id IS NULL FOR UPDATE",
    )
    .bind(input.direct_session_id)
    .bind(&input.device_id)
    .bind(&input.capability)
    .bind(token_hash(&input.nonce))
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let Some((access_id, verifier)) = row else {
        return Err(ApiError::Forbidden);
    };
    if !verify_secret(&input.credential, &verifier) {
        return Err(ApiError::Unauthorized);
    }
    sqlx::query::query(
        "UPDATE direct_ctun_sessions SET revoked_at=COALESCE(revoked_at,now()) WHERE id=$1",
    )
    .bind(input.direct_session_id)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    audit_tx(
        &mut tx,
        None,
        Some(&input.device_id),
        "temporary_access.disconnected",
        json!({"access_id":access_id,"direct_session_id":input.direct_session_id,"capability":input.capability}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    let _ = state
        .signaling
        .send_device(
            &input.device_id,
            json!({"type":"direct_revoke","direct_session_id":input.direct_session_id}),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn rendezvous_ws(
    State(state): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if headers
        .get(ORIGIN)
        .is_some_and(|origin| origin.as_bytes() != BROWSER_ORIGIN)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    ws.max_frame_size(64 * 1024)
        .max_message_size(64 * 1024)
        .on_upgrade(move |socket| rendezvous_socket(state, socket, !headers.contains_key(ORIGIN)))
}
/// Once a write stalls, cancellation must still supersede the old device
/// connection. Dropping a partially flushed write is safe because its caller
/// exits after at most a bounded best-effort Close, never reusing the sink
/// for further application messages.
async fn write_rendezvous_message<S: Sink<Message> + Unpin>(
    sink: &mut S,
    message: Message,
    cancellation: &mut Option<mpsc::UnboundedReceiver<()>>,
    deadline: StdDuration,
) -> bool {
    tokio::select! {
        biased;
        _ = async {
            match cancellation.as_mut() {
                Some(receiver) => { let _ = receiver.recv().await; }
                None => std::future::pending::<()>().await,
            }
        } => false,
        result = tokio::time::timeout(deadline, sink.send(message)) => {
            matches!(result, Ok(Ok(())))
        }
    }
}

// A single round trip per lease. Lock the device first, just as receiver
// replacement and close do. An old socket cannot touch the new advertisement.
// Advertisements normally have minutes left, so skip unchanged indexed rows.
const RENEW_RECEIVER: &str = "
    WITH active AS (
        SELECT id FROM devices WHERE id=$1 AND status='active' FOR SHARE
    ), renewed AS (
        UPDATE device_presence p
        SET expires_at=now()+interval '90 seconds', updated_at=now()
        FROM active WHERE p.device_id=active.id AND p.receiver_connection_id=$2
        RETURNING p.device_id
    ), extended AS (
        UPDATE device_endpoint_advertisements a
        SET expires_at=now()+interval '90 seconds'
        FROM renewed WHERE a.device_id=renewed.device_id
            AND (a.receiver_connection_id IS NULL OR a.receiver_connection_id=$2)
            AND a.expires_at>now()-interval '90 seconds'
            AND a.expires_at<now()+interval '90 seconds'
    )
    SELECT EXISTS(SELECT 1 FROM renewed)";

async fn rendezvous_until_heartbeat<S: Sink<Message> + Unpin>(
    out: &mut S,
    rx: &mut mpsc::Receiver<Message>,
    cancellation: &mut Option<mpsc::UnboundedReceiver<()>>,
    lease: impl std::future::Future<Output = bool>,
) -> bool {
    // Keep one renewal in flight across writes. A slow database must not
    // block revocations, cancellation or other queued signaling messages.
    tokio::pin!(lease);
    loop {
        let (message, heartbeat) = tokio::select! {
            biased;
            _ = async {
                match cancellation.as_mut() {
                    Some(cancel) => { let _ = cancel.recv().await; }
                    None => std::future::pending().await,
                }
            } => return false,
            valid = &mut lease => {
                if !valid { return false; }
                (Message::Text(json!({"type":"signal_keepalive"}).to_string()), true)
            }
            message = rx.recv() => match message {
                // The writer sends one bounded Close when this loop ends.
                Some(Message::Close(_)) | None => return false,
                Some(message) => (message, false),
            },
        };
        if !write_rendezvous_message(out, message, cancellation, RENDEZVOUS_WRITE_TIMEOUT).await {
            return false;
        }
        if heartbeat {
            return true;
        }
    }
}

async fn rendezvous_socket(state: AppState, socket: WebSocket, native: bool) {
    let (mut out, mut incoming) = socket.split();
    let first = match tokio::time::timeout(RENDEZVOUS_AUTH_TIMEOUT, incoming.next()).await {
        Ok(Some(Ok(Message::Text(first)))) => first,
        _ => {
            let _ = tokio::time::timeout(RENDEZVOUS_CLOSE_TIMEOUT, out.send(Message::Close(None)))
                .await;
            return;
        }
    };
    let Ok(first): Result<Value, _> = serde_json::from_str(&first) else {
        return;
    };
    let mut account_expiry = None;
    let (kind, identity, connection, mut rx, mut cancellation, install_proof) = match first
        .get("type")
        .and_then(Value::as_str)
    {
        Some("authenticate_device") => {
            let Some(id) = first
                .get("device_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
            else {
                return;
            };
            let Some(proof) = first.get("install_proof").and_then(Value::as_str) else {
                return;
            };
            let Some((connection, rx, cancellation)) =
                authenticate_device_receiver(&state, &id, proof, &first, native).await
            else {
                return;
            };
            (
                true,
                id,
                connection,
                rx,
                Some(cancellation),
                Some(proof.to_owned()),
            )
        }
        Some("authenticate_account") => {
            let Some(token) = first.get("access_token").and_then(Value::as_str) else {
                return;
            };
            let session_hash = token_hash(token);
            let session: Option<(Uuid, DateTime<Utc>)> = sqlx::query_as::query_as(
                "SELECT account_id,expires_at FROM sessions WHERE token_hash=$1 AND revoked_at IS NULL AND expires_at > clock_timestamp()"
            ).bind(&session_hash).fetch_optional(&state.db).await.ok().flatten();
            let Some((account, expires_at)) = session else {
                return;
            };
            account_expiry = Some(expires_at);
            let (tx, rx) = mpsc::channel(64);
            // Queue the greeting before publishing this exact account socket.
            let _ = tx.try_send(Message::Text(
                json!({"type":"authenticated","role":"account"}).to_string(),
            ));
            let (connection, _) = state.signaling.put_account(account, tx).await;
            (false, account.to_string(), connection, rx, None, None)
        }
        _ => return,
    };
    let session_deadline = async {
        if let Some(expires_at) = account_expiry {
            tokio::time::sleep((expires_at - Utc::now()).to_std().unwrap_or_default()).await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    let presence_lease = kind.then(|| (state.db.clone(), identity.clone()));
    let mut send_task = tokio::spawn(async move {
        let mut keepalive = tokio::time::interval(RENDEZVOUS_KEEPALIVE_INTERVAL);
        // Do not send an immediate keepalive: the authenticated acknowledgement
        // is already queued before this task starts.
        keepalive.tick().await;
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let lease = async {
                keepalive.tick().await;
                let Some((db, device_id)) = &presence_lease else {
                    return true;
                };
                sqlx::query_scalar::query_scalar::<_, bool>(RENEW_RECEIVER)
                    .bind(device_id)
                    .bind(connection)
                    .fetch_one(db)
                    .await
                    .unwrap_or(false)
            };
            if !rendezvous_until_heartbeat(&mut out, &mut rx, &mut cancellation, lease).await {
                break;
            }
        }
        let _ =
            tokio::time::timeout(RENDEZVOUS_CLOSE_TIMEOUT, out.send(Message::Close(None))).await;
    });
    tokio::select! {
        _ = &mut send_task => {}
        _ = session_deadline => {}
        _ = async {
            while let Some(Ok(message)) = incoming.next().await {
                let Message::Text(text) = message else {
                    continue;
                };
                if !kind {
                    continue;
                }
                let Ok(value) = serde_json::from_str::<Value>(&text) else {
                    continue;
                };
                if value.get("type").and_then(Value::as_str) == Some("device_receiver_state") {
                    if update_device_receiver(&state, &identity, connection, &value).await.is_err() {
                        break;
                    }
                    continue;
                }
                let Ok(ack) = serde_json::from_value::<DirectOfferAck>(value) else {
                    continue;
                };
                let (decision, outcome) = match ack.kind.as_str() {
                    "direct_offer_ack" => ("allow", Ok(OfferConsent::Once)),
                    "direct_offer_ack_always" => ("allow_always", Ok(OfferConsent::Always)),
                    "direct_offer_reject" => ("reject", Err(DirectOfferFailure::Denied)),
                    _ => continue,
                };
                if !install_proof.as_deref().is_some_and(|proof| {
                    verify_consent_receipt(
                        proof,
                        ack.direct_session_id,
                        decision,
                        &ack.consent_receipt,
                    )
                }) {
                    continue;
                }
                state
                    .signaling
                    .resolve_direct_offer(connection, ack.direct_session_id, outcome)
                    .await;
            }
        } => send_task.abort(),
    }
    if kind {
        if close_device_receiver(&state, &identity, connection)
            .await
            .is_ok()
        {
            notify_direct_revocations(&state, &identity).await;
        }
    } else if let Ok(account) = Uuid::parse_str(&identity) {
        state.signaling.remove_account(account, connection).await;
    }
    send_task.abort();
}

async fn authenticate_device_receiver(
    state: &AppState,
    id: &str,
    proof: &str,
    first: &Value,
    native: bool,
) -> Option<(Uuid, mpsc::Receiver<Message>, mpsc::UnboundedReceiver<()>)> {
    validate_install_proof(proof).ok()?;
    let (stored, mut form_factor): (String, String) = sqlx::query_as::query_as(
        "SELECT install_proof_hash,form_factor FROM devices WHERE id=$1 AND status='active'",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .ok()??;
    if !verify_secret(proof, &stored) || (!is_standard_ctun_form_factor(&form_factor) && !native) {
        return None;
    }
    let upgrade_to_headless_cli = form_factor == "desktop"
        && first.get("client_mode").and_then(Value::as_str) == Some("headless_cli");
    if upgrade_to_headless_cli {
        form_factor = "headless_cli".to_owned();
    }
    let receiver = ReceiverAdvertisement::parse(first, &form_factor)?;
    let connection = Uuid::new_v4();
    let mut tx = state.db.begin().await.ok()?;
    sqlx::query::query("SELECT id FROM devices WHERE id=$1 AND status='active' AND install_proof_hash=$2 FOR UPDATE")
        .bind(id).bind(&stored).fetch_optional(&mut *tx).await.ok()??;
    if upgrade_to_headless_cli {
        // Backfill legacy CLI devices that initially registered before form_factor tagging.
        if let Err(err) = sqlx::query::query(
            "UPDATE devices SET form_factor='headless_cli' WHERE id=$1 AND form_factor='desktop'",
        )
        .bind(id)
        .execute(&mut *tx)
        .await
        {
            tracing_message(&format!(
                "rendezvous backfill headless_cli failed device_id={id}: {err}"
            ));
            return None;
        }
    }
    if !is_standard_ctun_form_factor(&form_factor) {
        revoke_receiver_sessions(&mut tx, id).await.ok()?;
        sqlx::query::query("DELETE FROM device_endpoint_advertisements WHERE device_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .ok()?;
    }
    let (sender, rx) = mpsc::channel(64);
    let mut greeting = json!({"type":"authenticated","role":"device"});
    if receiver.receiver_policy_version.is_some() {
        let Value::Object(fields) = serde_json::to_value(&receiver).ok()? else {
            return None;
        };
        greeting.as_object_mut()?.extend(fields);
        greeting["receiver_connection_id"] = json!(connection);
    }
    sender.try_send(Message::Text(greeting.to_string())).ok()?;
    sqlx::query::query(
        "INSERT INTO device_presence(device_id,expires_at,receiver_connection_id,receiver_policy_version,
            allowed_owner_scopes,receiver_readiness) VALUES($1,now()+interval '90 seconds',$2,$3,$4,$5)
         ON CONFLICT(device_id) DO UPDATE SET expires_at=excluded.expires_at,updated_at=now(),
           receiver_connection_id=excluded.receiver_connection_id,
           receiver_policy_version=excluded.receiver_policy_version,
           allowed_owner_scopes=excluded.allowed_owner_scopes,receiver_readiness=excluded.receiver_readiness",
    )
    .bind(id).bind(connection).bind(receiver.receiver_policy_version.map(|version| version as i32))
    .bind(&receiver.allowed_owner_scopes).bind(&receiver.receiver_readiness).execute(&mut *tx).await.ok()?;
    // Use the same ordering as discovery and disconnect: lock the durable device before
    // changing the current socket. Serialize visibility with the commit.
    let cancellation = state
        .signaling
        .register_device(id.to_owned(), connection, sender, receiver)
        .await;
    if tx.commit().await.is_err() {
        state.signaling.remove_device(id, connection).await;
        return None;
    }
    Some((connection, rx, cancellation))
}

async fn revoke_receiver_sessions(tx: &mut Transaction<'_, Postgres>, id: &str) -> ApiResult<()> {
    sqlx::query::query(
        "UPDATE direct_ctun_sessions SET revoked_at=clock_timestamp()
         WHERE device_id=$1 AND revoked_at IS NULL AND expires_at>clock_timestamp()",
    )
    .bind(id)
    .execute(&mut **tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    Ok(())
}

async fn update_device_receiver(
    state: &AppState,
    id: &str,
    connection: Uuid,
    value: &Value,
) -> ApiResult<()> {
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let form_factor: String = sqlx::query_scalar::query_scalar(
        "SELECT form_factor FROM devices WHERE id=$1 AND status='active' FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?
    .ok_or(ApiError::Forbidden)?;
    let mut receiver = ReceiverAdvertisement::parse(value, &form_factor)
        .filter(|receiver| receiver.receiver_policy_version == Some(1))
        .ok_or(ApiError::Forbidden)?;
    let mut peers = state.signaling.inner.lock().await;
    let peer = peers
        .devices
        .get_mut(id)
        .filter(|peer| {
            peer.connection == connection && peer.receiver.receiver_policy_version == Some(1)
        })
        .ok_or(ApiError::Forbidden)?;
    receiver.supports_finite_session_expiry = peer.receiver.supports_finite_session_expiry;
    let withdraw = !matches!(
        receiver.receiver_readiness.as_str(),
        "ready" | "awaiting_confirmation"
    ) || receiver.allowed_owner_scopes != peer.receiver.allowed_owner_scopes;
    // Every affected session is revoked before the state update is exposed. Offer queueing
    // locks the direct session before the socket table, so release the socket table first.
    if withdraw {
        peer.receiver = receiver.clone();
    }
    drop(peers);
    if withdraw {
        revoke_receiver_sessions(&mut tx, id).await?;
    }
    let updated = sqlx::query::query(
        "UPDATE device_presence SET allowed_owner_scopes=$3,receiver_readiness=$4
         WHERE device_id=$1 AND receiver_connection_id=$2 AND expires_at>clock_timestamp()",
    )
    .bind(id)
    .bind(connection)
    .bind(&receiver.allowed_owner_scopes)
    .bind(&receiver.receiver_readiness)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    if updated.rows_affected() != 1 {
        return Err(ApiError::Forbidden);
    }
    let mut peers = state.signaling.inner.lock().await;
    let peer = peers
        .devices
        .get_mut(id)
        .filter(|peer| peer.connection == connection)
        .ok_or(ApiError::Forbidden)?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    peer.receiver = receiver;
    drop(peers);
    if withdraw {
        notify_direct_revocations(state, id).await;
    }
    Ok(())
}

async fn close_device_receiver(state: &AppState, id: &str, connection: Uuid) -> ApiResult<()> {
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    sqlx::query::query("SELECT id FROM devices WHERE id=$1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    if !state.signaling.remove_device(id, connection).await {
        return Err(ApiError::Conflict);
    }
    sqlx::query::query("DELETE FROM device_endpoint_advertisements WHERE device_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    revoke_receiver_sessions(&mut tx, id).await?;
    sqlx::query::query(
        "UPDATE device_presence SET expires_at=now(),updated_at=now(),allowed_owner_scopes=ARRAY[]::text[]
         WHERE device_id=$1 AND receiver_connection_id=$2",
    )
    .bind(id).bind(connection).execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    audit_tx(
        &mut tx,
        None,
        Some(id),
        "device.endpoint_disconnected",
        json!({}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)
}

fn verify_consent_receipt(
    install_proof: &str,
    direct_session_id: Uuid,
    decision: &str,
    receipt: &str,
) -> bool {
    let Ok(receipt) = URL_SAFE_NO_PAD.decode(receipt) else {
        return false;
    };
    let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(install_proof.as_bytes()) else {
        return false;
    };
    mac.update(format!("aixnn-consent-v1\n{direct_session_id}\n{decision}").as_bytes());
    mac.verify_slice(&receipt).is_ok()
}

#[derive(Deserialize)]
struct AuditQuery {
    device_id: Option<String>,
}

async fn list_audit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> ApiResult<Json<Vec<AuditEvent>>> {
    let account = authenticated_account(&state.db, &headers).await?;
    if let Some(device_id) = &query.device_id {
        validate_device_id(device_id)?;
    }
    // Auditors receive only device-scoped metadata.  A role never provides a
    // capability grant or any route to create a remote session.
    // A deleted ID may later be registered by a different installation. Never
    // expose the previous installation's history through its successor's roles.
    let rows = sqlx::query_as::query_as(
        "SELECT id,actor_account_id,device_id,kind,detail,occurred_at FROM audit_events \
         WHERE ($2::text IS NULL OR device_id=$2) \
           AND (actor_account_id=$1 OR EXISTS (SELECT 1 FROM devices d WHERE d.id=audit_events.device_id \
             AND d.created_at<=audit_events.occurred_at AND (d.owner_account_id=$1 OR EXISTS ( \
               SELECT 1 FROM device_roles r WHERE r.device_id=d.id AND r.account_id=$1 AND r.role='auditor')))) \
         ORDER BY occurred_at DESC LIMIT 200",
    )
    .bind(account)
    .bind(query.device_id)
    .fetch_all(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    Ok(Json(rows))
}

pub(crate) async fn authenticated_account(db: &PgPool, headers: &HeaderMap) -> ApiResult<Uuid> {
    let token = bearer(headers)?;
    sqlx::query_as::query_as("SELECT account_id FROM sessions WHERE token_hash=$1 AND revoked_at IS NULL AND expires_at > now()")
        .bind(token_hash(token)).fetch_optional(db).await.map_err(|_| ApiError::Internal)?.map(|x: (Uuid,)| x.0).ok_or(ApiError::Unauthorized)
}

async fn account_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<AccountProfile>> {
    let token = bearer(&headers)?;
    let row: Option<(Uuid, String, bool, DateTime<Utc>, bool)> = sqlx::query_as::query_as(
        "SELECT a.id,a.email,a.password_configured,s.expires_at, \
         EXISTS(SELECT 1 FROM account_primary_devices p WHERE p.account_id=a.id) \
         FROM sessions s JOIN accounts a ON a.id=s.account_id \
         WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND s.expires_at>now()",
    )
    .bind(token_hash(token))
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    let (account_id, email, password_configured, expires_at, has_primary_device) =
        row.ok_or(ApiError::Unauthorized)?;
    Ok(Json(AccountProfile {
        account_id,
        email,
        password_configured,
        has_primary_device,
        expires_at,
    }))
}

async fn set_initial_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<InitialPasswordRequest>,
) -> ApiResult<StatusCode> {
    let account = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, account).await?;
    validate_password(&input.password)?;
    let hash = hash_secret(&input.password)?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    // A stale bearer cannot turn itself into a step-up factor by bootstrapping a password.
    if !primary_device::recent_interactive_session(&mut tx, account, &headers).await? {
        return Err(ApiError::ConnectionConflict("recent_signin_required"));
    }
    let result=sqlx::query::query("UPDATE accounts SET password_hash=$1,password_configured=true WHERE id=$2 AND password_configured=false").bind(hash).bind(account).execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    if result.rows_affected() != 1 {
        return Err(ApiError::Conflict);
    }
    audit_tx(
        &mut tx,
        Some(account),
        None,
        "account.password_configured",
        json!({}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(StatusCode::NO_CONTENT)
}
pub(crate) async fn require_verified(db: &PgPool, account: Uuid) -> ApiResult<()> {
    let verified: Option<(Uuid,)> = sqlx::query_as::query_as(
        "SELECT id FROM accounts WHERE id=$1 AND email_verified_at IS NOT NULL",
    )
    .bind(account)
    .fetch_optional(db)
    .await
    .map_err(|_| ApiError::Internal)?;
    verified.map(|_| ()).ok_or(ApiError::Forbidden)
}
pub(crate) async fn audit(
    db: &PgPool,
    actor: Option<Uuid>,
    device: Option<&str>,
    kind: &str,
    detail: Value,
) -> ApiResult<()> {
    let mut tx = db.begin().await.map_err(|_| ApiError::Internal)?;
    audit_tx(&mut tx, actor, device, kind, detail).await?;
    tx.commit().await.map_err(|_| ApiError::Internal)
}

pub(crate) async fn audit_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor: Option<Uuid>,
    device: Option<&str>,
    kind: &str,
    detail: Value,
) -> ApiResult<()> {
    // One CTE is one PostgreSQL transaction.  In particular, no Rust future
    // owns the `FOR UPDATE` chain lock while it awaits another operation.
    // `jsonb::text` is canonicalized by PostgreSQL, and the payload has only
    // server-selected metadata (never business content or bearer artifacts).
    let id = Uuid::new_v4();
    let occurred_at = Utc::now();
    sqlx::query::query("WITH prior AS ( \
             SELECT head_hash FROM audit_chain_state WHERE singleton=TRUE FOR UPDATE \
         ), appended AS ( \
             INSERT INTO audit_events(id,actor_account_id,device_id,kind,detail,occurred_at,previous_hash,event_hash) \
             SELECT $1,$2,$3,$4,$5,$6,p.head_hash, \
                 encode(digest(concat_ws('|',p.head_hash,$1::text,coalesce($2::text,''),coalesce($3,''),$4, \
                    to_char($6 AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),$5::text),'sha256'),'hex') \
             FROM prior p RETURNING event_hash \
         ) \
         UPDATE audit_chain_state SET head_hash=(SELECT event_hash FROM appended),updated_at=$6 WHERE singleton=TRUE")
        .bind(id)
        .bind(actor)
        .bind(device)
        .bind(kind)
        .bind(detail)
        .bind(occurred_at)
        .execute(&mut **tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    Ok(())
}
fn bearer(headers: &HeaderMap) -> ApiResult<&str> {
    headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| !v.is_empty())
        .ok_or(ApiError::Unauthorized)
}
pub(crate) async fn issue_session(
    state: &AppState,
    account_id: Uuid,
) -> ApiResult<SessionResponse> {
    let access_token = opaque_token();
    let expires_at = Utc::now() + state.session_ttl;
    // Only interactive password/email and completed MFA reach this issuer.
    // Trusted-client and CLI exchange issuers deliberately leave the marker null.
    sqlx::query::query("INSERT INTO sessions(token_hash,account_id,expires_at,interactive_authenticated_at) VALUES($1,$2,$3,now())")
        .bind(token_hash(&access_token)).bind(account_id).bind(expires_at)
        .execute(&state.db).await.map_err(|_| ApiError::Internal)?;
    audit(
        &state.db,
        Some(account_id),
        None,
        "account.login",
        json!({}),
    )
    .await?;
    Ok(SessionResponse {
        access_token,
        account_id,
        expires_at,
    })
}

pub(crate) async fn rate_limit(
    db: &PgPool,
    scope: &str,
    subject: &str,
    limit: i32,
    window: Duration,
) -> ApiResult<()> {
    sqlx::query::query(AUTH_RATE_LIMIT_CLEANUP_SQL)
        .execute(db)
        .await
        .map_err(|_| ApiError::Internal)?;
    let attempts: (i32, DateTime<Utc>) = sqlx::query_as::query_as(
        "INSERT INTO auth_rate_limits(scope,subject_hash) VALUES($1,$2) \
         ON CONFLICT(scope,subject_hash) DO UPDATE SET \
           attempts=CASE WHEN auth_rate_limits.window_started_at<$3 THEN 1 ELSE auth_rate_limits.attempts+1 END, \
           window_started_at=CASE WHEN auth_rate_limits.window_started_at<$3 THEN now() ELSE auth_rate_limits.window_started_at END \
         RETURNING attempts, window_started_at",
    ).bind(scope).bind(token_hash(subject)).bind(Utc::now() - window).fetch_one(db).await.map_err(|_| ApiError::Internal)?;
    if attempts.0 <= limit {
        return Ok(());
    }
    if matches!(scope, "temporary-access-connect" | "device-invitation") {
        // The limiter uses a strict cutoff. Round up past the end of this
        // existing fixed window without extending it for rejected requests.
        let remaining = (attempts.1 + window - Utc::now()).num_seconds().max(0);
        return Err(ApiError::RateLimitedFor(remaining as u64 + 1));
    }
    Err(ApiError::RateLimited)
}

async fn rate_limit_tx(
    tx: &mut Transaction<'_, Postgres>,
    scope: &str,
    subject: &str,
    limit: i32,
    window: Duration,
) -> ApiResult<()> {
    sqlx::query::query(AUTH_RATE_LIMIT_CLEANUP_SQL)
        .execute(&mut **tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    let attempts: (i32,) = sqlx::query_as::query_as(
        "INSERT INTO auth_rate_limits(scope,subject_hash) VALUES($1,$2) \
         ON CONFLICT(scope,subject_hash) DO UPDATE SET \
           attempts=CASE WHEN auth_rate_limits.window_started_at<$3 THEN 1 ELSE auth_rate_limits.attempts+1 END, \
           window_started_at=CASE WHEN auth_rate_limits.window_started_at<$3 THEN now() ELSE auth_rate_limits.window_started_at END \
         RETURNING attempts",
    ).bind(scope).bind(token_hash(subject)).bind(Utc::now() - window).fetch_one(&mut **tx).await.map_err(|_| ApiError::Internal)?;
    if attempts.0 > limit {
        Err(ApiError::RateLimited)
    } else {
        Ok(())
    }
}

fn encrypt_mfa_secret(key: &[u8; 32], secret: &str) -> ApiResult<Vec<u8>> {
    let mut nonce = [0_u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| ApiError::Internal)?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), secret.as_bytes())
        .map_err(|_| ApiError::Internal)?;
    Ok([nonce.as_slice(), ciphertext.as_slice()].concat())
}

fn decrypt_mfa_secret(key: &[u8; 32], encrypted: &[u8]) -> ApiResult<String> {
    let (nonce, ciphertext) = encrypted.split_at_checked(12).ok_or(ApiError::Internal)?;
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| ApiError::Internal)?;
    let secret = cipher
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| ApiError::Internal)?;
    String::from_utf8(secret).map_err(|_| ApiError::Internal)
}

fn totp_secret() -> String {
    let mut bytes = [0_u8; 20];
    OsRng.fill_bytes(&mut bytes);
    base32_encode(&bytes)
}

fn verify_totp_code(secret: &str, code: &str) -> bool {
    if code.len() != MFA_TOTP_DIGITS as usize || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let Ok(value) = code.parse::<u32>() else {
        return false;
    };
    (-1..=1).any(|offset| {
        totp_code(
            secret,
            Utc::now().timestamp() / MFA_TOTP_PERIOD_SECONDS + offset,
        )
        .is_some_and(|expected| expected == value)
    })
}

fn totp_code(secret: &str, counter: i64) -> Option<u32> {
    let key = base32_decode(secret)?;
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(&key).ok()?;
    mac.update(&(counter as u64).to_be_bytes());
    let bytes = mac.finalize().into_bytes();
    let offset = (bytes[19] & 0x0f) as usize;
    let binary = ((bytes[offset] & 0x7f) as u32) << 24
        | (bytes[offset + 1] as u32) << 16
        | (bytes[offset + 2] as u32) << 8
        | bytes[offset + 3] as u32;
    Some(binary % 10_u32.pow(MFA_TOTP_DIGITS))
}

fn base32_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut output = String::new();
    let mut buffer = 0_u32;
    let mut bits = 0_u8;
    for byte in bytes {
        buffer = (buffer << 8) | *byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            output.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        output.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    output
}

fn base32_decode(input: &str) -> Option<Vec<u8>> {
    let mut output = Vec::new();
    let mut buffer = 0_u32;
    let mut bits = 0_u8;
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | value as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            output.push((buffer >> bits) as u8);
        }
    }
    Some(output)
}

async fn consume_recovery_code(
    tx: &mut Transaction<'_, Postgres>,
    account_id: Uuid,
    code: &str,
) -> ApiResult<bool> {
    let normalized = code
        .chars()
        .filter(|character| !matches!(character, '-' | ' '))
        .collect::<String>()
        .to_ascii_uppercase();
    if normalized.len() != 16 || !normalized.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Ok(false);
    }
    let used: Option<(String,)> = sqlx::query_as::query_as("UPDATE mfa_recovery_codes SET used_at=now() WHERE account_id=$1 AND code_hash=$2 AND used_at IS NULL RETURNING code_hash")
        .bind(account_id).bind(token_hash(&normalized)).fetch_optional(&mut **tx).await.map_err(|_| ApiError::Internal)?;
    Ok(used.is_some())
}

async fn replace_recovery_codes(
    tx: &mut Transaction<'_, Postgres>,
    account_id: Uuid,
) -> ApiResult<Vec<String>> {
    sqlx::query::query("DELETE FROM mfa_recovery_codes WHERE account_id=$1")
        .bind(account_id)
        .execute(&mut **tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    let codes = (0..MFA_RECOVERY_CODE_COUNT)
        .map(|_| recovery_code())
        .collect::<Vec<_>>();
    for code in &codes {
        let normalized = code.replace('-', "");
        sqlx::query::query("INSERT INTO mfa_recovery_codes(code_hash,account_id) VALUES($1,$2)")
            .bind(token_hash(&normalized))
            .bind(account_id)
            .execute(&mut **tx)
            .await
            .map_err(|_| ApiError::Internal)?;
    }
    Ok(codes)
}

fn recovery_code() -> String {
    let mut bytes = [0_u8; 8];
    OsRng.fill_bytes(&mut bytes);
    let code = format!("{:016X}", u64::from_be_bytes(bytes));
    format!("{}-{}", &code[..8], &code[8..])
}

async fn revoke_other_sessions(
    tx: &mut Transaction<'_, Postgres>,
    account_id: Uuid,
    current_token: &str,
) -> ApiResult<()> {
    sqlx::query::query("UPDATE sessions SET revoked_at=now() WHERE account_id=$1 AND token_hash<>$2 AND revoked_at IS NULL")
        .bind(account_id)
        .bind(token_hash(current_token))
        .execute(&mut **tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    sqlx::query::query("UPDATE mfa_signin_challenges SET consumed_at=now() WHERE account_id=$1 AND consumed_at IS NULL").bind(account_id).execute(&mut **tx).await.map_err(|_| ApiError::Internal)?;
    Ok(())
}

fn url_encode(value: &str) -> String {
    value.bytes().fold(String::new(), |mut output, byte| {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                output.push(byte as char)
            }
            _ => output.push_str(&format!("%{byte:02X}")),
        }
        output
    })
}

pub(crate) fn opaque_token() -> String {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}
fn is_opaque_token_shape(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}
pub(crate) fn token_hash(token: &str) -> String {
    format!("{:x}", Sha256::digest(token.as_bytes()))
}
fn turn_rest_credential(secret: &str, username: &str) -> ApiResult<String> {
    let mut mac =
        <Hmac<Sha1> as Mac>::new_from_slice(secret.as_bytes()).map_err(|_| ApiError::Internal)?;
    mac.update(username.as_bytes());
    Ok(base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes()))
}
fn hash_secret(secret: &str) -> ApiResult<String> {
    Argon2::default()
        .hash_password(secret.as_bytes(), &SaltString::generate(&mut OsRng))
        .map(|h| h.to_string())
        .map_err(|_| ApiError::Internal)
}
fn verify_secret(secret: &str, hash: &str) -> bool {
    PasswordHash::new(hash).ok().is_some_and(|parsed| {
        Argon2::default()
            .verify_password(secret.as_bytes(), &parsed)
            .is_ok()
    })
}
fn normalize_email(email: &str) -> ApiResult<String> {
    let normalized = email.trim().to_ascii_lowercase();
    if normalized.len() > 320
        || !normalized.contains('@')
        || normalized.starts_with('@')
        || normalized.ends_with('@')
    {
        Err(ApiError::BadRequest("invalid email"))
    } else {
        Ok(normalized)
    }
}
fn validate_password(password: &str) -> ApiResult<()> {
    if password.len() < 12 || password.len() > 1024 {
        Err(ApiError::BadRequest("password must be 12-1024 bytes"))
    } else {
        Ok(())
    }
}
fn validate_trusted_client_label(label: &str) -> ApiResult<()> {
    let trimmed = label.trim();
    if trimmed.is_empty() || trimmed.len() > 120 || trimmed.chars().any(char::is_control) {
        Err(ApiError::BadRequest(
            "trusted client label must be 1-120 non-control characters",
        ))
    } else {
        Ok(())
    }
}
// Migration 0033 retains historical AX installations in the owned-device list.
// Session binding and LAN admission still require an active, owned database row.
fn existing_device_id(id: &str) -> bool {
    validate_device_id(id).is_ok()
        || id.strip_prefix("AX-").is_some_and(|suffix| {
            (6..=120).contains(&suffix.len())
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        })
}

// New registrations require canonical 12-digit numeric device IDs.
// Leading zeros are permitted for legacy 6-11 digit numeric IDs zero-padded by migration 0033.
fn validate_device_id(id: &str) -> ApiResult<()> {
    if id.len() == 12 && id.bytes().all(|byte| byte.is_ascii_digit()) {
        Ok(())
    } else {
        Err(ApiError::BadRequest("invalid device_id"))
    }
}
fn validate_install_proof(proof: &str) -> ApiResult<()> {
    if proof.len() < 32 || proof.len() > 1024 {
        Err(ApiError::BadRequest("install_proof must be 32-1024 bytes"))
    } else {
        Ok(())
    }
}
fn is_local_endpoint_candidate(address: SocketAddr) -> bool {
    match address {
        SocketAddr::V4(ip) => {
            ip.ip().is_loopback() || ip.ip().is_private() || ip.ip().is_link_local()
        }
        SocketAddr::V6(ip) => {
            ip.ip().is_loopback()
                || (ip.ip().segments()[0] & 0xfe00) == 0xfc00
                || ((ip.ip().segments()[0] & 0xffc0) == 0xfe80 && ip.scope_id() != 0)
        }
    }
}

fn is_public_endpoint_candidate(address: SocketAddr) -> bool {
    match address.ip() {
        IpAddr::V4(ip) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_private()
                && !ip.is_link_local()
        }
        IpAddr::V6(ip) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && (ip.segments()[0] & 0xfe00) != 0xfc00
                && (ip.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

fn normalize_endpoint_candidates(
    mut candidates: Vec<String>,
    legacy_candidate: Option<String>,
) -> ApiResult<Vec<String>> {
    if candidates.is_empty() {
        if let Some(candidate) = legacy_candidate {
            candidates.push(candidate);
        }
    }
    candidates.retain(|candidate| !candidate.trim().is_empty());
    let mut unique = HashSet::new();
    candidates.retain(|candidate| unique.insert(candidate.clone()));
    if candidates.is_empty() || candidates.len() > 16 {
        return Err(ApiError::BadRequest(
            "candidates must contain 1-16 addresses",
        ));
    }
    Ok(candidates)
}

fn validate_direct_endpoint(
    candidate: &str,
    certificate_der_b64: &str,
    fingerprint: &str,
    expires_at: DateTime<Utc>,
    allow_public: bool,
) -> ApiResult<()> {
    // SocketAddr deliberately excludes hostnames, URLs, paths, and arbitrary
    // destinations. Published candidates must also match LocalEndpointService:
    // loopback/private/link-local candidates, or a native-STUN-authorized
    // server-reflexive public candidate.
    let address = candidate
        .parse::<SocketAddr>()
        .map_err(|_| ApiError::BadRequest("candidate must be an IP socket address"))?;
    if !(is_local_endpoint_candidate(address)
        || (allow_public && is_public_endpoint_candidate(address)))
    {
        return Err(ApiError::BadRequest(
            "candidate must be a local/private/link-local address or an authorized public address",
        ));
    }
    if expires_at <= Utc::now() || expires_at > Utc::now() + Duration::minutes(10) {
        return Err(ApiError::BadRequest(
            "endpoint expiry must be within ten minutes",
        ));
    }
    validate_endpoint_certificate(certificate_der_b64, fingerprint)
}

fn validate_endpoint_certificate(certificate_der_b64: &str, fingerprint: &str) -> ApiResult<()> {
    if fingerprint.len() != 64 || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::BadRequest("invalid certificate fingerprint"));
    }
    let der = URL_SAFE_NO_PAD
        .decode(certificate_der_b64)
        .map_err(|_| ApiError::BadRequest("invalid certificate DER"))?;
    if !(64..=24 * 1024).contains(&der.len())
        || format!("{:x}", Sha256::digest(&der)) != fingerprint.to_ascii_lowercase()
    {
        return Err(ApiError::BadRequest("certificate fingerprint mismatch"));
    }
    Ok(())
}

fn validate_relay_metadata(
    candidate: Option<&str>,
    route: Option<&str>,
    expires_at: DateTime<Utc>,
) -> ApiResult<()> {
    match (candidate, route) {
        (None, None) => Ok(()),
        (Some(candidate), Some(route)) => {
            let address = candidate.parse::<SocketAddr>().map_err(|_| {
                ApiError::BadRequest("relay_candidate must be an IP socket address")
            })?;
            if address.ip().is_unspecified() || address.port() == 0 {
                return Err(ApiError::BadRequest("relay_candidate is not routable"));
            }
            if route.len() < 16
                || route.len() > 256
                || !route
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            {
                return Err(ApiError::BadRequest("invalid relay_route"));
            }
            if expires_at <= Utc::now() || expires_at > Utc::now() + Duration::minutes(10) {
                return Err(ApiError::BadRequest(
                    "relay expiry must be within ten minutes",
                ));
            }
            Ok(())
        }
        _ => Err(ApiError::BadRequest(
            "relay_candidate and relay_route must be provided together",
        )),
    }
}

fn validate_turn_candidate(candidate: &str) -> ApiResult<()> {
    let address = candidate
        .parse::<SocketAddr>()
        .map_err(|_| ApiError::BadRequest("turn_candidate must be an IP socket address"))?;
    if address.port() == 0 || !is_public_endpoint_candidate(address) {
        return Err(ApiError::BadRequest("turn_candidate is not routable"));
    }
    Ok(())
}
fn validate_capabilities(values: &[String]) -> ApiResult<()> {
    let unique: HashSet<_> = values.iter().collect();
    if values.is_empty()
        || values.len() != unique.len()
        || values
            .iter()
            .any(|value| !CAPABILITIES.contains(&value.as_str()))
    {
        Err(ApiError::BadRequest("invalid capabilities"))
    } else {
        Ok(())
    }
}

fn validate_grant_schedule(
    starts_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> ApiResult<()> {
    if starts_at < now {
        return Err(ApiError::BadRequest("starts_at must not be in the past"));
    }
    if expires_at <= now || expires_at > now + Duration::days(365) {
        return Err(ApiError::BadRequest("expires_at must be within one year"));
    }
    if starts_at >= expires_at {
        return Err(ApiError::BadRequest("starts_at must be before expires_at"));
    }
    Ok(())
}

fn validate_unattended_grant_subject(
    subject_verified: bool,
    requires_local_confirmation: bool,
) -> ApiResult<()> {
    if !requires_local_confirmation && !subject_verified {
        return Err(ApiError::Forbidden);
    }
    Ok(())
}

fn validate_capability(value: &str) -> ApiResult<()> {
    if CAPABILITIES.contains(&value) {
        Ok(())
    } else {
        Err(ApiError::BadRequest("invalid capability"))
    }
}

/// Preserve the complete capability vocabulary for grants and historical
/// metadata, but never create or consume a session for an incomplete path.
fn validate_remote_session_capability(value: &str) -> ApiResult<()> {
    validate_capability(value)?;
    if REMOTE_SESSION_CAPABILITIES.contains(&value) {
        Ok(())
    } else {
        Err(ApiError::Forbidden)
    }
}

fn validate_nonce(nonce: &str) -> ApiResult<()> {
    if (16..=512).contains(&nonce.len()) {
        Ok(())
    } else {
        Err(ApiError::BadRequest("nonce must be 16-512 bytes"))
    }
}
fn is_unique(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(db) if db.code().as_deref() == Some("23505"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn normalize_device_platform_accepts_canonical_values_and_rejects_unknown() {
        use super::normalize_device_platform;
        assert_eq!(normalize_device_platform(Some("windows")), Some("windows"));
        assert_eq!(normalize_device_platform(Some(" WIN32 ")), Some("windows"));
        assert_eq!(normalize_device_platform(Some("darwin")), Some("macos"));
        assert_eq!(normalize_device_platform(Some("macOS")), Some("macos"));
        assert_eq!(normalize_device_platform(Some("linux")), Some("linux"));
        assert_eq!(normalize_device_platform(Some("Android")), Some("android"));
        assert_eq!(normalize_device_platform(Some("iOS")), Some("ios"));
        assert_eq!(normalize_device_platform(Some("solaris")), None);
        assert_eq!(normalize_device_platform(Some("   ")), None);
        assert_eq!(normalize_device_platform(None), None);
    }

    #[test]
    fn connect_rate_limit_advertises_wait_without_changing_other_limits() {
        let response = ApiError::RateLimitedFor(62).into_response();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[axum::http::header::RETRY_AFTER], "62");
        assert!(ApiError::RateLimited
            .into_response()
            .headers()
            .get(axum::http::header::RETRY_AFTER)
            .is_none());
    }

    #[test]
    fn device_code_lifetime_requires_explicit_exact_scope() {
        use super::*;
        let now = Utc::now();
        let mut input: CreateTemporaryAccessRequest = serde_json::from_value(json!({
            "kind":"security_code", "purpose":"device security code", "capabilities":["device.connect"],
            "expires_at":now+Duration::days(364), "max_uses":1_000_000
        })).unwrap();
        assert!(!input.until_revoked);
        assert!(validate_credential_limits(&input, now).is_ok());
        input.until_revoked = true;
        assert!(validate_credential_limits(&input, now).is_err());
        input.expires_at = None;
        assert!(validate_credential_limits(&input, now).is_err());
        input.max_uses = None;
        assert!(validate_credential_limits(&input, now).is_ok());
        for kind in ["one_time_code", "password", "invitation"] {
            input.kind = kind.into();
            assert!(validate_credential_limits(&input, now).is_err());
        }
        input.kind = "security_code".into();
        input.capabilities.push("ssh.terminal".into());
        assert!(validate_credential_limits(&input, now).is_err());
        input.until_revoked = false;
        assert!(validate_credential_limits(&input, now).is_err());
        input.kind = "password".into();
        input.expires_at = Some(now + Duration::hours(1));
        input.max_uses = Some(2);
        assert!(validate_credential_limits(&input, now).is_err());
        input.max_uses = Some(1);
        assert!(validate_credential_limits(&input, now).is_ok());
        assert_eq!(
            temporary_session_expiry(None, now),
            now + Duration::minutes(5)
        );
        assert_eq!(
            temporary_session_expiry(Some(now + Duration::seconds(2)), now),
            now + Duration::seconds(2)
        );
    }
    #[test]
    fn owned_device_online_is_separate_from_lifecycle_and_seen_history() {
        let device = super::OwnedDevice {
            id: "000000123456".into(),
            form_factor: "desktop".into(),
            platform: None,
            receiver_policy_version: None,
            allowed_owner_scopes: vec![],
            receiver_readiness: "ready".into(),
            display_name: "Test device".into(),
            status: "active".into(),
            online: false,
            connection_ready: false,
            last_seen_at: Some(chrono::Utc::now()),
            claimed_at: None,
        };
        let value = serde_json::to_value(device).unwrap();
        assert_eq!(value["status"], "active");
        assert_eq!(value["online"], false);
        assert_eq!(value["connection_ready"], false);
        assert!(value["last_seen_at"].is_string());
    }

    #[test]
    fn receiver_advertisement_supports_headless_cli_and_desktop_standard_ctun() {
        assert!(super::is_standard_ctun_form_factor("desktop"));
        assert!(super::is_standard_ctun_form_factor("headless_cli"));
        assert!(!super::is_standard_ctun_form_factor("linux_headless"));

        let legacy = serde_json::json!({});
        let desktop = super::ReceiverAdvertisement::parse(&legacy, "desktop").unwrap();
        assert_eq!(desktop.form_factor, "desktop");
        let cli_legacy = super::ReceiverAdvertisement::parse(&legacy, "headless_cli").unwrap();
        assert_eq!(cli_legacy.form_factor, "headless_cli");

        let explicit_cli = serde_json::json!({"form_factor": "headless_cli"});
        assert!(super::ReceiverAdvertisement::parse(&explicit_cli, "headless_cli").is_some());
        assert!(super::ReceiverAdvertisement::parse(&explicit_cli, "desktop").is_none());
        assert!(super::ReceiverAdvertisement::parse(&legacy, "linux_headless").is_none());
    }

    #[tokio::test]
    #[ignore = "requires DATABASE_URL PostgreSQL; uses one connection with a temporary table"]
    async fn invitation_limit_reports_remaining_window_without_extending_it() {
        use sqlx::executor::Executor;
        let db = sqlx_postgres::PgPoolOptions::new().max_connections(1)
            .connect(&std::env::var("DATABASE_URL").unwrap()).await.unwrap();
        db.execute("CREATE TEMP TABLE auth_rate_limits (scope text, subject_hash text, attempts integer DEFAULT 1, window_started_at timestamptz DEFAULT now(), PRIMARY KEY(scope, subject_hash))").await.unwrap();
        let attempt = || super::rate_limit(&db, "device-invitation", "test", 10, chrono::Duration::minutes(5));
        for _ in 0..10 {
            attempt().await.unwrap();
        }
        db.execute("UPDATE pg_temp.auth_rate_limits SET window_started_at = now() - interval '134 seconds'").await.unwrap();
        for _ in 0..2 {
            assert!(matches!(attempt().await, Err(ApiError::RateLimitedFor(164..=167))));
        }
        db.execute("UPDATE pg_temp.auth_rate_limits SET window_started_at = now() - interval '301 seconds'").await.unwrap();
        attempt().await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires DATABASE_URL PostgreSQL; only uses rollback-scoped temporary tables"]
    async fn owned_devices_query_checks_presence_expiry_lifecycle_and_owner() {
        use sqlx::executor::Executor;
        let db =
            sqlx_postgres::PgPool::connect(&std::env::var("DATABASE_URL").expect("DATABASE_URL"))
                .await
                .unwrap();
        let mut transaction = db.begin().await.unwrap();
        transaction.execute("CREATE TEMP TABLE devices (id text,display_name text,status text,last_seen_at timestamptz,claimed_at timestamptz,owner_account_id uuid,created_at timestamptz,form_factor text NOT NULL DEFAULT 'desktop',platform text) ON COMMIT DROP").await.unwrap();
        transaction.execute("CREATE TEMP TABLE device_presence (device_id text,expires_at timestamptz,updated_at timestamptz,receiver_policy_version integer,receiver_readiness text NOT NULL DEFAULT 'ready',allowed_owner_scopes text[] NOT NULL DEFAULT '{}') ON COMMIT DROP").await.unwrap();
        transaction.execute("CREATE TEMP TABLE device_endpoint_advertisements (device_id text, expires_at timestamptz) ON COMMIT DROP").await.unwrap();
        transaction.execute("INSERT INTO device_endpoint_advertisements VALUES ('live', now()+interval '1 minute'), ('republishing',now()), ('expired',now()+interval '1 minute'), ('suspended',now()+interval '1 minute')").await.unwrap();
        let owner = uuid::Uuid::new_v4();
        for (id, status, expiry, seen) in [
            ("live", "active", Some(60), -86400),
            ("republishing", "active", Some(60), 0),
            ("waiting", "active", Some(60), 0),
            ("expired", "active", Some(-1), 0),
            ("boundary", "active", Some(0), 0),
            ("missing", "active", None, 0),
            ("suspended", "suspended", Some(60), 0),
            ("revoked", "revoked", Some(60), 0),
            ("other-owner", "active", Some(60), 0),
        ] {
            sqlx::query::query(
                "INSERT INTO devices (id,display_name,status,last_seen_at,claimed_at,owner_account_id,created_at)
                 VALUES ($1,$1,$2,now()+make_interval(secs=>$3),NULL,$4,now())",
            )
            .bind(id)
            .bind(status)
            .bind(f64::from(seen))
            .bind(if id == "other-owner" {
                uuid::Uuid::new_v4()
            } else {
                owner
            })
            .execute(&mut *transaction)
            .await
            .unwrap();
            if let Some(seconds) = expiry {
                sqlx::query::query("INSERT INTO device_presence (device_id,expires_at,updated_at) VALUES ($1,now()+make_interval(secs=>$2),now()-interval '10 seconds')")
                    .bind(id).bind(f64::from(seconds)).execute(&mut *transaction).await.unwrap();
            }
        }
        let devices: Vec<super::OwnedDevice> = sqlx::query_as::query_as(super::OWNED_DEVICES_QUERY)
            .bind(owner)
            .fetch_all(&mut *transaction)
            .await
            .unwrap();
        assert_eq!(devices.len(), 8, "other account devices must not leak");
        for device in devices {
            assert_eq!(device.online, matches!(device.id.as_str(), "live" | "republishing" | "waiting"), "{}", device.id);
            assert_eq!(device.connection_ready, device.id == "live", "{}", device.id);
            if device.id == "live" {
                assert!(
                    device.last_seen_at.unwrap()
                        > chrono::Utc::now() - chrono::Duration::minutes(1),
                    "presence refresh must update displayed last seen"
                );
            }
            if ["expired", "boundary", "missing"].contains(&device.id.as_str()) {
                assert_eq!(
                    device.status, "active",
                    "offline must not replace lifecycle status"
                );
            }
        }
        transaction.rollback().await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires DATABASE_URL PostgreSQL with direct_ctun_sessions table"]
    async fn direct_offer_enqueue_is_ordered_with_grant_revocation() {
        use super::*;
        let mut state = test_app_state();
        state.db = PgPool::connect(&std::env::var("DATABASE_URL").unwrap())
            .await
            .unwrap();
        // 按迁移 0009/0016/0030 及 12 位 devices.id 约束构造完整的显式列名测试夹具，避免位置插入失效。
        let account_id = Uuid::new_v4();
        let email = format!("dispatch-ordering-{}@example.test", account_id.simple());
        let device_num: u64 = 900_000_000_000 + (account_id.as_u128() % 99_999_999_999) as u64;
        let device = device_num.to_string();
        let ssh_token_id = Uuid::new_v4();
        let session = Uuid::new_v4();
        let nonce_hash = "0".repeat(64);
        sqlx::query::query(
            "INSERT INTO accounts(id, email, password_hash, email_verified_at) VALUES ($1, $2, 'not-a-password', now())",
        )
        .bind(account_id)
        .bind(&email)
        .execute(&state.db)
        .await
        .unwrap();
        sqlx::query::query(
            "INSERT INTO devices(id, install_proof_hash, owner_account_id, status) VALUES ($1, 'test-install-proof-hash', $2, 'active')",
        )
        .bind(&device)
        .bind(account_id)
        .execute(&state.db)
        .await
        .unwrap();
        sqlx::query::query(
            "INSERT INTO device_ssh_access_tokens(id, device_id, created_by_account_id, token_hash, token_prefix, label, expires_at) VALUES ($1, $2, $3, $4, 'test', 'dispatch-ordering', now()+interval '5 minutes')",
        )
        .bind(ssh_token_id)
        .bind(&device)
        .bind(account_id)
        .bind(token_hash(&ssh_token_id.to_string()))
        .execute(&state.db)
        .await
        .unwrap();
        sqlx::query::query(
            "INSERT INTO direct_ctun_sessions(id, device_id, capability, nonce_hash, expires_at, revoked_at, ssh_access_token_id) VALUES ($1, $2, 'ssh.terminal', $3, now()+interval '1 minute', NULL, $4)",
        )
        .bind(session)
        .bind(&device)
        .bind(&nonce_hash)
        .bind(ssh_token_id)
        .execute(&state.db)
        .await
        .unwrap();

        let (sender, mut messages) = mpsc::channel(4);
        let _peer = state.signaling.put_device(device.clone(), sender).await;
        let offer = json!({"type":"direct_offer","direct_session_id":session});
        let revoked = json!({"type":"direct_revoke","direct_session_id":session});
        let update = || {
            sqlx::query::query("UPDATE direct_ctun_sessions SET revoked_at=now() WHERE id=$1")
                .bind(session)
        };

        // Pause inside the enqueue future and probe the lock that the grant
        // revoker needs to update all its derived sessions.
        let queue = || async {
            state
                .signaling
                .queue_direct_offer(&device, session, offer.clone())
                .await
                .unwrap()
        };
        assert!(
            dispatch_direct_offer(state.db.begin().await.unwrap(), &device, session, async {
                let locked = sqlx::query::query(
                    "SELECT id FROM direct_ctun_sessions WHERE id=$1 FOR NO KEY UPDATE NOWAIT",
                )
                .bind(session)
                .fetch_one(&state.db)
                .await
                .unwrap_err();
                assert_eq!(
                    locked.as_database_error().unwrap().code().as_deref(),
                    Some("55P03")
                );
                queue().await
            })
            .await
            .unwrap()
            .is_some()
        );
        update().execute(&state.db).await.unwrap();
        notify_direct_revocations(&state, &device).await;
        assert_eq!(
            messages.try_recv().unwrap(),
            Message::Text(offer.to_string())
        );
        assert_eq!(
            messages.try_recv().unwrap(),
            Message::Text(revoked.to_string())
        );

        // If revocation already owns the row, dispatch waits for the commit
        // and then skips enqueue even though its original snapshot was live.
        sqlx::query::query("UPDATE direct_ctun_sessions SET revoked_at=NULL WHERE id=$1")
            .bind(session)
            .execute(&state.db)
            .await
            .unwrap();
        let mut revocation = state.db.begin().await.unwrap();
        update().execute(&mut *revocation).await.unwrap();
        let dispatch =
            dispatch_direct_offer(state.db.begin().await.unwrap(), &device, session, queue());
        tokio::pin!(dispatch);
        assert!(
            tokio::time::timeout(StdDuration::from_millis(150), &mut dispatch)
                .await
                .is_err()
        );
        revocation.commit().await.unwrap();
        notify_direct_revocations(&state, &device).await;
        assert!(tokio::time::timeout(StdDuration::from_secs(2), dispatch)
            .await
            .unwrap()
            .unwrap()
            .is_none());
        assert_eq!(
            messages.try_recv().unwrap(),
            Message::Text(revoked.to_string())
        );
        assert!(messages.try_recv().is_err());

        // 按外键逆序清理测试夹具行，保持多次重复运行洁净。
        sqlx::query::query("DELETE FROM direct_ctun_sessions WHERE id=$1")
            .bind(session)
            .execute(&state.db)
            .await
            .unwrap();
        sqlx::query::query("DELETE FROM device_ssh_access_tokens WHERE id=$1")
            .bind(ssh_token_id)
            .execute(&state.db)
            .await
            .unwrap();
        sqlx::query::query("DELETE FROM devices WHERE id=$1")
            .bind(&device)
            .execute(&state.db)
            .await
            .unwrap();
        sqlx::query::query("DELETE FROM accounts WHERE id=$1")
            .bind(account_id)
            .execute(&state.db)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn connection_conflicts_preserve_http_status_and_report_a_stable_reason() {
        for code in [
            "device_not_ready",
            "device_offline",
            "connection_not_accepted",
        ] {
            let response = super::ApiError::ConnectionConflict(code).into_response();
            assert_eq!(response.status(), axum::http::StatusCode::CONFLICT);
            let bytes = axum::body::to_bytes(response.into_body(), 2048)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["error"], code);
        }
    }

    #[test]
    fn historical_ids_only_bind_matching_session_headers() {
        let id = "AX-legacy_installation";
        let mut headers = HeaderMap::new();
        headers.insert("x-aixnn-device-id", id.parse().unwrap());
        headers.insert("x-aixnn-install-proof", "x".repeat(40).parse().unwrap());
        assert!(primary_device::Identity::for_session(&headers, id).is_ok());
        assert!(primary_device::Identity::for_session(&headers, "123456789012").is_err());
        assert!(primary_device::Identity::from_headers(&headers).is_none());
        assert!(validate_device_id(id).is_err());
        headers.append("x-aixnn-device-id", id.parse().unwrap());
        assert!(primary_device::Identity::for_session(&headers, id).is_err());
    }

    #[test]
    fn device_id_validation_requires_twelve_ascii_digits() {
        for id in ["000000123456", "000123456789", "123456789012"] {
            assert!(super::validate_device_id(id).is_ok());
        }
        for id in [
            "123456",
            "123456789",
            "AX-44a2c6f0e5fa457c8dda2acb",
            "ax-535aa756b658c213c54f5ea3",
            "12345",
            "1234567890123",
            "12345678901a",
            "１２３４５６７８９０１２",
            "123 456 7890",
            "",
        ] {
            assert!(super::validate_device_id(id).is_err());
        }
    }

    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    #[test]
    fn temporary_credentials_have_distinct_safe_formats() {
        let code = temporary_credential("one_time_code");
        assert_eq!(code.len(), 16);
        assert!(code.bytes().all(|byte| byte.is_ascii_digit()));
        let password = temporary_credential("password");
        assert_eq!(password.len(), 12);
        assert_eq!(URL_SAFE_NO_PAD.decode(&password).unwrap().len(), 9);
        assert!(password
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')));
        assert_ne!(code, password);
    }

    #[test]
    fn endpoint_candidate_sets_are_bounded_deduplicated_and_legacy_compatible() {
        assert_eq!(
            normalize_endpoint_candidates(
                vec!["192.168.1.2:4444".into(), "192.168.1.2:4444".into()],
                None,
            )
            .unwrap(),
            vec!["192.168.1.2:4444"]
        );
        assert_eq!(
            normalize_endpoint_candidates(Vec::new(), Some("127.0.0.1:4444".into())).unwrap(),
            vec!["127.0.0.1:4444"]
        );
        assert!(normalize_endpoint_candidates(Vec::new(), None).is_err());
        assert!(normalize_endpoint_candidates(
            (0..17).map(|port| format!("10.0.0.1:{port}")).collect(),
            None,
        )
        .is_err());
    }

    #[test]
    fn temporary_connection_session_deadline_follows_the_verified_kind() {
        let now = Utc::now();
        let short_deadline = now + Duration::minutes(1);
        let sentinel = v1_credential_expiry(None);
        assert_eq!(requested_connection_tool(Some("proxy")), Some("proxy"));
        for tool in [
            "desktop",
            "view",
            "files",
            "terminal",
            "mirror",
            "forward",
            "proxy",
            "usb",
            "camera",
            "microphone",
            "voice",
            "ai",
            "ai_share",
            "aix_control",
            "control_mcp",
        ] {
            assert_eq!(requested_connection_tool(Some(tool)), Some(tool));
        }
        for kind in ["password", "one_time_code", "security_code"] {
            assert_eq!(
                connection_session_expiry(
                    "device.connect",
                    kind,
                    Some(short_deadline),
                    None,
                    false,
                    now
                ),
                short_deadline
            );
            let long_deadline = now + Duration::hours(1);
            assert_eq!(
                connection_session_expiry(
                    "device.connect",
                    kind,
                    Some(long_deadline),
                    None,
                    false,
                    now
                ),
                now + Duration::minutes(5)
            );
            assert_eq!(
                connection_session_expiry(
                    "device.connect",
                    kind,
                    Some(long_deadline),
                    None,
                    true,
                    now
                ),
                long_deadline
            );
            assert_eq!(
                connection_session_expiry(
                    "device.connect",
                    kind,
                    Some(now + Duration::days(2)),
                    None,
                    true,
                    now
                ),
                now + Duration::hours(24)
            );
        }
        assert_eq!(
            connection_session_expiry("device.connect", "security_code", None, None, true, now),
            sentinel
        );
        assert_eq!(
            connection_session_expiry(
                "device.connect",
                "invitation",
                Some(short_deadline),
                None,
                false,
                now
            ),
            sentinel
        );
        assert_eq!(
            connection_session_expiry(
                "device.connect",
                "invitation",
                None,
                Some(short_deadline),
                true,
                now
            ),
            short_deadline
        );
        assert_eq!(
            connection_session_expiry("network.proxy", "security_code", None, None, true, now),
            now + Duration::minutes(5)
        );
        assert_eq!(
            temporary_session_wire_expiry("device.connect", short_deadline, false),
            None
        );
        assert_eq!(
            temporary_session_wire_expiry("device.connect", short_deadline, true),
            Some(short_deadline)
        );
        assert_eq!(
            temporary_session_wire_expiry("device.connect", sentinel, false),
            Some(sentinel)
        );
    }

    #[test]
    fn endpoint_discovery_response_keeps_legacy_first_candidate() {
        let response = DeviceEndpointAdvertisement {
            credential_kind: None,
            session_expires_at: None,
            direct_session_id: Uuid::nil(),
            authorization_id: Uuid::nil(),
            candidate: "192.168.1.2:4444".into(),
            candidates: vec!["192.168.1.2:4444".into(), "10.0.0.2:4444".into()],
            certificate_der_b64: "synthetic-certificate".into(),
            certificate_fingerprint: "0".repeat(64),
            expires_at: Utc::now() + Duration::minutes(1),
            relay_candidate: None,
            relay_node_id: None,
            relay_route: None,
            turn_candidate: None,
            relay_registration: None,
            active_relay_registration: None,
            relay_websocket_url: None,
        };
        let value = serde_json::to_value(response).unwrap();
        assert_eq!(value["candidate"], "192.168.1.2:4444");
        assert_eq!(
            value["candidates"],
            json!(["192.168.1.2:4444", "10.0.0.2:4444"])
        );
    }

    #[test]
    fn confirmation_required_readiness_is_explicit() {
        assert_eq!(
            endpoint_readiness_state_with_consent(true, true, true),
            "confirmation_required"
        );
        assert_eq!(
            endpoint_readiness_state_with_consent(true, true, false),
            "ready"
        );
        assert_eq!(
            endpoint_readiness_state_with_consent(true, false, true),
            "stale"
        );
    }

    #[test]
    fn relay_metadata_requires_a_routable_pair_and_bounded_route() {
        let expiry = Utc::now() + Duration::minutes(5);
        assert!(validate_relay_metadata(None, None, expiry).is_ok());
        assert!(validate_relay_metadata(Some("203.0.113.10:4444"), None, expiry).is_err());
        assert!(validate_relay_metadata(None, Some("relay-route-123456"), expiry).is_err());
        assert!(validate_relay_metadata(
            Some("203.0.113.10:4444"),
            Some("relay-route-123456"),
            expiry,
        )
        .is_ok());
        assert!(
            validate_relay_metadata(Some("0.0.0.0:4444"), Some("relay-route-123456"), expiry,)
                .is_err()
        );
        assert!(validate_relay_metadata(
            Some("203.0.113.10:4444"),
            Some("bad/route-123456"),
            expiry,
        )
        .is_err());
    }

    #[test]
    fn production_remote_database_requires_certificate_validated_tls() {
        let remote_verify_full = PgConnectOptions::from_str(
            "postgres://user:password@db.example.test/app?sslmode=verify-full",
        )
        .unwrap();
        assert!(
            enforce_production_database_tls(AppEnvironment::Production, &remote_verify_full)
                .is_ok()
        );

        for ssl_mode in ["disable", "allow", "prefer", "require", "verify-ca"] {
            let options = PgConnectOptions::from_str(&format!(
                "postgres://user:password@db.example.test/app?sslmode={ssl_mode}"
            ))
            .unwrap();
            assert!(enforce_production_database_tls(AppEnvironment::Production, &options).is_err());
            assert!(enforce_production_database_tls(AppEnvironment::Development, &options).is_ok());
        }

        for database_url in [
            "postgres://user:password@127.0.0.1/app",
            "postgres://user:password@[::1]/app",
            "postgres://user:password@localhost/app",
        ] {
            let options = PgConnectOptions::from_str(database_url).unwrap();
            assert!(enforce_production_database_tls(AppEnvironment::Production, &options).is_ok());
        }
        let unix_socket = PgConnectOptions::new().socket("/var/run/postgres");
        assert!(enforce_production_database_tls(AppEnvironment::Production, &unix_socket).is_ok());
    }

    #[test]
    fn production_listener_policy_requires_loopback_and_disables_dev_exposure() {
        let loopback_v4: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let loopback_v6: SocketAddr = "[::1]:8080".parse().unwrap();
        let public_v4: SocketAddr = "0.0.0.0:8080".parse().unwrap();
        let public_v6: SocketAddr = "[::]:8080".parse().unwrap();

        assert!(enforce_production_listener_policy(
            AppEnvironment::Production,
            loopback_v4,
            false,
            false
        )
        .is_ok());
        assert!(enforce_production_listener_policy(
            AppEnvironment::Production,
            loopback_v6,
            false,
            false
        )
        .is_ok());
        assert!(enforce_production_listener_policy(
            AppEnvironment::Production,
            public_v4,
            false,
            false
        )
        .is_err());
        assert!(enforce_production_listener_policy(
            AppEnvironment::Production,
            public_v6,
            false,
            false
        )
        .is_err());
        assert!(enforce_production_listener_policy(
            AppEnvironment::Production,
            loopback_v4,
            true,
            false
        )
        .is_err());
        assert!(enforce_production_listener_policy(
            AppEnvironment::Production,
            loopback_v4,
            false,
            true
        )
        .is_err());
        assert!(enforce_production_listener_policy(
            AppEnvironment::Development,
            public_v4,
            true,
            true
        )
        .is_ok());
    }

    fn parse_runtime_config(values: &[(&str, &str)]) -> Result<RuntimeConfig, &'static str> {
        RuntimeConfig::from_values(|name| {
            values
                .iter()
                .find_map(|(key, value)| (*key == name).then(|| (*value).to_owned()))
        })
    }

    #[test]
    fn runtime_config_rejects_invalid_environment_ttl_flags_and_turn_triples() {
        let base = [
            ("APP_ENV", "development"),
            ("CONTROL_PLANE_BIND", "127.0.0.1:8080"),
            ("DATABASE_URL", "postgres://user:password@127.0.0.1/app"),
            (
                "MFA_SECRET_ENCRYPTION_KEY",
                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY",
            ),
            ("AIXNN_DEV_EXPOSE_VERIFICATION_TOKEN", "true"),
            ("AIXNN_DEV_EXPOSE_PASSWORD_RESET_TOKEN", "true"),
        ];
        assert!(parse_runtime_config(&base).is_ok());
        assert!(parse_runtime_config(&[
            ("APP_ENV", "preview"),
            ("CONTROL_PLANE_BIND", "127.0.0.1:8080"),
            ("DATABASE_URL", "postgres://user:password@127.0.0.1/app"),
        ])
        .is_err());
        assert!(parse_runtime_config(&[
            ("APP_ENV", "development"),
            ("CONTROL_PLANE_BIND", "127.0.0.1:8080"),
            ("DATABASE_URL", "postgres://user:password@127.0.0.1/app"),
            ("SESSION_TTL_HOURS", "0"),
        ])
        .is_err());
        assert!(parse_runtime_config(&[
            ("APP_ENV", "development"),
            ("CONTROL_PLANE_BIND", "127.0.0.1:8080"),
            ("DATABASE_URL", "postgres://user:password@127.0.0.1/app"),
            ("AIXNN_DEV_EXPOSE_VERIFICATION_TOKEN", "yes"),
        ])
        .is_err());
        assert!(parse_runtime_config(&[
            ("APP_ENV", "development"),
            ("CONTROL_PLANE_BIND", "127.0.0.1:8080"),
            ("DATABASE_URL", "postgres://user:password@127.0.0.1/app"),
            (
                "MFA_SECRET_ENCRYPTION_KEY",
                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"
            ),
            ("AIXNN_DEV_EXPOSE_VERIFICATION_TOKEN", "true"),
            ("AIXNN_DEV_EXPOSE_PASSWORD_RESET_TOKEN", "true"),
            ("AIXNN_TURN_HOST", ""),
            ("AIXNN_TURN_REALM", "aixnn.test"),
            (
                "AIXNN_TURN_SHARED_SECRET",
                "0123456789abcdef0123456789abcdef"
            ),
        ])
        .is_err());
    }

    #[test]
    fn production_runtime_config_requires_secure_delivery_and_database_settings() {
        let production = [
            ("APP_ENV", "production"),
            ("CONTROL_PLANE_BIND", "[::1]:8080"),
            (
                "MFA_SECRET_ENCRYPTION_KEY",
                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY",
            ),
            (
                "DATABASE_URL",
                "postgres://user:password@db.example.test/app?sslmode=verify-full",
            ),
            (
                "VERIFICATION_DELIVERY_WEBHOOK_URL",
                "https://mailer.example.test/verify",
            ),
            (
                "PASSWORD_RESET_DELIVERY_WEBHOOK_URL",
                "https://mailer.example.test/reset",
            ),
            (
                DELIVERY_WEBHOOK_AUTH_SECRET_ENV,
                "0123456789abcdef0123456789abcdef",
            ),
            ("AIXNN_DEV_EXPOSE_VERIFICATION_TOKEN", "false"),
            ("AIXNN_DEV_EXPOSE_PASSWORD_RESET_TOKEN", "false"),
        ];
        assert!(parse_runtime_config(&production).is_ok());

        let insecure_database = [
            ("APP_ENV", "production"),
            ("CONTROL_PLANE_BIND", "127.0.0.1:8080"),
            (
                "MFA_SECRET_ENCRYPTION_KEY",
                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY",
            ),
            (
                "DATABASE_URL",
                "postgres://user:password@db.example.test/app?sslmode=require",
            ),
            (
                "VERIFICATION_DELIVERY_WEBHOOK_URL",
                "https://mailer.example.test/verify",
            ),
            (
                "PASSWORD_RESET_DELIVERY_WEBHOOK_URL",
                "https://mailer.example.test/reset",
            ),
            (
                DELIVERY_WEBHOOK_AUTH_SECRET_ENV,
                "0123456789abcdef0123456789abcdef",
            ),
        ];
        assert!(parse_runtime_config(&insecure_database).is_err());

        let insecure_webhook = [
            ("APP_ENV", "production"),
            ("CONTROL_PLANE_BIND", "127.0.0.1:8080"),
            (
                "MFA_SECRET_ENCRYPTION_KEY",
                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY",
            ),
            (
                "DATABASE_URL",
                "postgres://user:password@db.example.test/app?sslmode=verify-full",
            ),
            (
                "VERIFICATION_DELIVERY_WEBHOOK_URL",
                "http://mailer.example.test/verify",
            ),
            (
                "PASSWORD_RESET_DELIVERY_WEBHOOK_URL",
                "https://mailer.example.test/reset",
            ),
            (
                DELIVERY_WEBHOOK_AUTH_SECRET_ENV,
                "0123456789abcdef0123456789abcdef",
            ),
        ];
        assert!(parse_runtime_config(&insecure_webhook).is_err());
    }

    #[test]
    fn opaque_tokens_are_unrecoverably_stored_as_digests() {
        let token = opaque_token();
        assert!(is_opaque_token_shape(&token));
        assert!(!is_opaque_token_shape("short"));
        assert!(!is_opaque_token_shape(&format!("{}=", token)));
        assert_eq!(token_hash(&token).len(), 64);
        assert_ne!(token, token_hash(&token));
    }
    #[test]
    fn argon2_proofs_verify_without_storing_plaintext() {
        let stored = hash_secret("z".repeat(32).as_str()).unwrap();
        assert!(verify_secret(&"z".repeat(32), &stored));
        assert!(!verify_secret(&"x".repeat(32), &stored));
    }
    #[test]
    fn native_consent_receipt_is_bound_to_session_and_decision() {
        let proof = "install-proof-for-test-only";
        let session = Uuid::new_v4();
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(proof.as_bytes()).unwrap();
        mac.update(format!("aixnn-consent-v1\n{session}\nallow").as_bytes());
        let receipt = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        assert!(verify_consent_receipt(proof, session, "allow", &receipt));
        assert!(!verify_consent_receipt(proof, session, "reject", &receipt));
        assert!(!verify_consent_receipt(proof, session, "allow_always", &receipt));
        assert!(!verify_consent_receipt(
            proof,
            Uuid::new_v4(),
            "allow",
            &receipt
        ));
    }
    #[test]
    fn scope_is_deny_first_and_rejects_duplicates() {
        assert!(validate_capabilities(&["ssh.terminal".into()]).is_ok());
        assert!(validate_capabilities(&["made.up".into()]).is_err());
        assert!(validate_capabilities(&["ssh.terminal".into(), "ssh.terminal".into()]).is_err());
    }

    #[test]
    fn grant_schedule_is_immediate_or_future_and_strictly_ordered() {
        let now = Utc::now();
        assert!(validate_grant_schedule(now, now + Duration::minutes(5), now).is_ok());
        assert!(validate_grant_schedule(
            now + Duration::minutes(5),
            now + Duration::minutes(6),
            now
        )
        .is_ok());
        assert!(validate_grant_schedule(
            now - Duration::seconds(1),
            now + Duration::minutes(5),
            now
        )
        .is_err());
        assert!(validate_grant_schedule(
            now + Duration::minutes(5),
            now + Duration::minutes(5),
            now
        )
        .is_err());
        assert!(validate_grant_schedule(now, now + Duration::days(366), now).is_err());
    }

    #[test]
    fn unattended_grants_require_a_verified_subject() {
        assert!(validate_unattended_grant_subject(true, false).is_ok());
        assert!(validate_unattended_grant_subject(true, true).is_ok());
        assert!(validate_unattended_grant_subject(false, true).is_ok());
        assert_eq!(
            validate_unattended_grant_subject(false, false)
                .unwrap_err()
                .to_string(),
            "forbidden"
        );
    }

    #[test]
    fn desktop_capabilities_are_valid_for_typed_sessions() {
        for capability in [
            "screen.share",
            "desktop.control",
            "clipboard.read",
            "clipboard.write",
        ] {
            assert!(validate_capability(capability).is_ok());
            assert!(validate_remote_session_capability(capability).is_ok());
        }
        for capability in REMOTE_SESSION_CAPABILITIES {
            assert!(validate_remote_session_capability(capability).is_ok());
        }
    }
    #[test]
    fn trusted_client_labels_are_metadata_not_secrets() {
        assert!(validate_trusted_client_label("Work laptop").is_ok());
        assert!(validate_trusted_client_label("  ").is_err());
        assert!(validate_trusted_client_label(&"x".repeat(121)).is_err());
    }
    #[test]
    fn direct_endpoint_candidates_match_local_endpoint_service_policy() {
        for candidate in ["127.0.0.1:48000", "10.0.0.1:48000", "169.254.1.1:48000"] {
            assert!(is_local_endpoint_candidate(candidate.parse().unwrap()));
        }
        for candidate in ["8.8.8.8:48000", "[fe80::1]:48000", "0.0.0.0:48000"] {
            assert!(!is_local_endpoint_candidate(candidate.parse().unwrap()));
        }
        assert!(is_local_endpoint_candidate(
            "[fd00::1]:48000".parse().unwrap()
        ));
        assert!(is_local_endpoint_candidate("[::1]:48000".parse().unwrap()));
        assert!(is_local_endpoint_candidate(
            "[fe80::1%5]:48000".parse().unwrap()
        ));
        assert!(!is_local_endpoint_candidate(
            "[fe80::1]:48000".parse().unwrap()
        ));
    }

    #[test]
    fn public_server_reflexive_candidates_are_not_local_candidates() {
        for candidate in ["8.8.8.8:48000", "[2001:4860:4860::8888]:48000"] {
            let address = candidate.parse().unwrap();
            assert!(!is_local_endpoint_candidate(address));
            assert!(is_public_endpoint_candidate(address));
        }
        for candidate in ["0.0.0.0:48000", "127.0.0.1:48000", "[::1]:48000"] {
            assert!(!is_public_endpoint_candidate(candidate.parse().unwrap()));
        }
    }
    #[test]
    fn endpoint_readiness_is_advisory_for_both_liveness_signals() {
        assert_eq!(endpoint_readiness_state(true, true), "ready");
        assert_eq!(endpoint_readiness_state(true, false), "stale");
        assert_eq!(endpoint_readiness_state(false, true), "stale");
        assert_eq!(endpoint_readiness_state(false, false), "unavailable");
    }

    #[tokio::test]
    async fn direct_offer_ack_resolves_only_the_matching_connection_and_session() {
        let hub = SignalingHub::default();
        let (tx, _rx) = mpsc::channel(1);
        let (connection, _) = hub.put_device("AX-device".into(), tx).await;
        let session = Uuid::new_v4();
        let other_session = Uuid::new_v4();
        let (ack_tx, mut ack_rx) = oneshot::channel();
        hub.inner
            .lock()
            .await
            .direct_offer_acks
            .insert((connection, session), ack_tx);

        assert!(
            !hub.resolve_direct_offer(Uuid::new_v4(), session, Ok(OfferConsent::Once))
                .await
        );
        assert!(
            !hub.resolve_direct_offer(connection, other_session, Ok(OfferConsent::Once))
                .await
        );
        assert!(matches!(
            ack_rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert!(hub.resolve_direct_offer(connection, session, Ok(OfferConsent::Once)).await);
        assert_eq!(ack_rx.await, Ok(Ok(OfferConsent::Once)));
    }

    #[tokio::test]
    async fn direct_offer_signed_rejection_and_missing_ack_are_distinct() {
        let hub = SignalingHub::default();
        let (tx, _rx) = mpsc::channel(1);
        let (connection, _) = hub.put_device("AX-device".into(), tx).await;
        for (decision, expected) in [
            (
                Some(Err(DirectOfferFailure::Denied)),
                DirectOfferFailure::Denied,
            ),
            (None, DirectOfferFailure::Timeout),
        ] {
            let session = Uuid::new_v4();
            let (ack_tx, ack_rx) = oneshot::channel();
            hub.inner
                .lock()
                .await
                .direct_offer_acks
                .insert((connection, session), ack_tx);
            if let Some(decision) = decision {
                assert!(
                    hub.resolve_direct_offer(connection, session, decision)
                        .await
                );
            }
            assert_eq!(
                hub.wait_for_direct_offer((connection, ack_rx), session, StdDuration::ZERO)
                    .await,
                Err(expected),
            );
            assert!(hub.inner.lock().await.direct_offer_acks.is_empty());
        }
    }

    #[tokio::test]
    async fn replacing_device_signal_drops_superseded_offer_ack_waiters() {
        let hub = SignalingHub::default();
        let (old_tx, _old_rx) = mpsc::channel(1);
        let (old_connection, _) = hub.put_device("AX-device".into(), old_tx).await;
        let session = Uuid::new_v4();
        let (ack_tx, ack_rx) = oneshot::channel();
        hub.inner
            .lock()
            .await
            .direct_offer_acks
            .insert((old_connection, session), ack_tx);

        let (tx, _rx) = mpsc::channel(1);
        hub.put_device("AX-device".into(), tx).await;

        assert_eq!(
            hub.wait_for_direct_offer((old_connection, ack_rx), session, StdDuration::ZERO)
                .await,
            Err(DirectOfferFailure::Offline),
        );
    }

    #[tokio::test]
    async fn stale_device_disconnect_cannot_remove_replacement() {
        let hub = SignalingHub::default();
        let (old_tx, _old_rx) = mpsc::channel(1);
        let (old_connection, _) = hub.put_device("AX-device".into(), old_tx).await;
        let (new_tx, _new_rx) = mpsc::channel(1);
        let (new_connection, _) = hub.put_device("AX-device".into(), new_tx).await;

        assert!(!hub.remove_device("AX-device", old_connection).await);
        assert!(hub
            .inner
            .lock()
            .await
            .devices
            .get("AX-device")
            .is_some_and(|peer| peer.connection == new_connection));
        assert!(hub.remove_device("AX-device", new_connection).await);
        assert!(!hub.inner.lock().await.devices.contains_key("AX-device"));
    }

    #[tokio::test]
    async fn device_revocation_queues_close_without_waiting_for_heartbeat() {
        let hub = SignalingHub::default();
        let (tx, mut rx) = mpsc::channel(2);
        let (_, _cancellation) = hub.put_device("AX-device".into(), tx).await;
        hub.revoke_device_connections("AX-device").await;
        assert!(matches!(rx.try_recv(), Ok(Message::Text(text)) if text.contains("device_lifecycle_revoked")));
        assert!(matches!(rx.try_recv(), Ok(Message::Close(None))));
    }

    #[tokio::test]
    async fn full_device_signal_queue_cancels_the_matching_connection() {
        let hub = SignalingHub::default();
        let (tx, mut rx) = mpsc::channel(1);
        let (_, mut cancellation) = hub.put_device("AX-device".into(), tx).await;
        assert!(
            hub.send_device("AX-device", json!({"type":"direct_offer"}))
                .await
        );

        hub.revoke_device_connections("AX-device").await;

        assert!(!hub.inner.lock().await.devices.contains_key("AX-device"));
        assert!(matches!(rx.try_recv(), Ok(Message::Text(_))));
        assert_eq!(cancellation.recv().await, Some(()));
        assert!(
            !hub.send_device("AX-device", json!({"type":"direct_offer"}))
                .await
        );
    }

    #[tokio::test]
    async fn direct_offer_revoke_stays_ordered_on_the_original_connection() {
        let hub = SignalingHub::default();
        let (tx, mut rx) = mpsc::channel(2);
        let (connection, _) = hub.put_device("AX-device".into(), tx).await;
        let session = Uuid::new_v4();

        assert!(
            hub.send_device_for_connection(
                "AX-device",
                connection,
                json!({"type":"direct_offer","direct_session_id":session}),
            )
            .await
        );
        assert!(
            hub.send_device_for_connection(
                "AX-device",
                connection,
                json!({"type":"direct_revoke","direct_session_id":session}),
            )
            .await
        );

        assert_eq!(
            rx.recv().await,
            Some(Message::Text(
                json!({"type":"direct_offer","direct_session_id":session}).to_string()
            ))
        );
        assert_eq!(
            rx.recv().await,
            Some(Message::Text(
                json!({"type":"direct_revoke","direct_session_id":session}).to_string()
            ))
        );
    }

    #[tokio::test]
    async fn replacing_device_signal_does_not_deliver_to_the_replacement_connection() {
        let hub = SignalingHub::default();
        let (old_tx, _old_rx) = mpsc::channel(1);
        let (old_connection, mut old_cancellation) =
            hub.put_device("AX-device".into(), old_tx).await;
        let (tx, mut rx) = mpsc::channel(1);
        let (connection, _) = hub.put_device("AX-device".into(), tx).await;

        assert_ne!(old_connection, connection);
        assert_eq!(old_cancellation.recv().await, Some(()));
        assert!(
            !hub.send_device_for_connection(
                "AX-device",
                old_connection,
                json!({"type":"direct_revoke"}),
            )
            .await
        );
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }
    #[test]
    fn coturn_rest_credential_is_hmac_sha1_standard_base64() {
        // Independent `openssl dgst -sha1 -hmac secret -binary | base64` vector.
        assert_eq!(
            turn_rest_credential("secret", "1234:user").unwrap(),
            "TOULffkZMvfceQnPB56NGjcf9ls="
        );
    }
    async fn authenticated_delivery_webhook(
        State(expected_header): State<String>,
        headers: HeaderMap,
    ) -> StatusCode {
        if headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|actual| actual == expected_header)
        {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::UNAUTHORIZED
        }
    }

    async fn authenticated_delivery_webhook_url(
        auth_secret: &str,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/", post(authenticated_delivery_webhook))
            .with_state(format!("Bearer {auth_secret}"));
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{address}"), server)
    }

    #[test]
    fn delivery_webhooks_require_a_separate_nonblank_secret() {
        for secret in [None, Some(" \t".to_owned())] {
            assert!(VerificationDelivery::from_config(
                Some("https://mailer.example.test/verification".to_owned()),
                secret.clone(),
                None,
                AppEnvironment::Production,
                false,
            )
            .is_err());
            assert!(PasswordResetDelivery::from_config(
                Some("https://mailer.example.test/password-reset".to_owned()),
                secret,
                None,
                AppEnvironment::Production,
                false,
            )
            .is_err());
        }
        assert!(VerificationDelivery::from_config(
            Some("https://username:password@mailer.example.test/verification".to_owned()),
            Some(opaque_token()),
            None,
            AppEnvironment::Production,
            false,
        )
        .is_err());
        assert!(PasswordResetDelivery::from_config(
            Some("https://mailer.example.test/password-reset".to_owned()),
            Some(format!("invalid{}header", char::from(10))),
            None,
            AppEnvironment::Production,
            false,
        )
        .is_err());
    }

    #[tokio::test]
    async fn verification_delivery_authenticates_webhook_with_bearer_header() {
        let auth_secret = opaque_token();
        let (url, server) = authenticated_delivery_webhook_url(&auth_secret).await;
        let delivery = VerificationDelivery::Webhook {
            client: reqwest::Client::new(),
            url,
            auth_secret,
        };

        assert_eq!(
            delivery
                .deliver("person@example.test", &opaque_token(), Utc::now())
                .await
                .unwrap(),
            None
        );
        server.abort();
    }

    #[tokio::test]
    async fn password_reset_delivery_authenticates_webhook_with_bearer_header() {
        let auth_secret = opaque_token();
        let (url, server) = authenticated_delivery_webhook_url(&auth_secret).await;
        let delivery = PasswordResetDelivery::Webhook {
            client: reqwest::Client::new(),
            url,
            auth_secret,
        };

        assert_eq!(
            delivery
                .deliver("person@example.test", &opaque_token(), Utc::now())
                .await
                .unwrap(),
            None
        );
        server.abort();
    }

    #[test]
    fn relay_websocket_url_requires_tls_except_loopback() {
        for url in [
            "wss://relay.example/v1/relay/ws",
            "ws://127.0.0.1:8080/v1/relay/ws",
            "ws://[::1]:8080/v1/relay/ws",
        ] {
            assert!(validate_relay_websocket_url(url).is_ok());
        }
        for url in [
            "ws://relay.example/v1/relay/ws",
            "https://relay.example/v1/relay/ws",
            "wss://user:secret@relay.example/v1/relay/ws",
            "wss://relay.example/v1/relay/ws?token=secret",
        ] {
            assert!(validate_relay_websocket_url(url).is_err());
        }
    }

    #[tokio::test]
    async fn healthz_is_empty_and_unknown_paths_are_not_routed() {
        let app = Router::new().route("/healthz", get(health));
        let response = app
            .clone()
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let response = app
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
    fn websocket_request(uri: &str) -> Request<Body> {
        Request::builder()
            .uri(uri)
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .body(Body::empty())
            .unwrap()
    }
    pub(super) fn test_app_state() -> AppState {
        AppState {
            db: PgPool::connect_lazy("postgres://localhost/aixnn").unwrap(),
            device_enrollment_origin: device_enrollment::DEFAULT_ORIGIN.into(),
            session_ttl: Duration::hours(24),
            personal_relay_secret: [42; 32],
            orca_hub: orca_bridge::Hub::new([42; 32]),
            cloudflare_dns: None,
            mfa_secret_encryption_key: *b"0123456789abcdef0123456789abcdef",
            verification_delivery: VerificationDelivery::ExplicitDevelopmentResponse,
            password_reset_delivery: PasswordResetDelivery::ExplicitDevelopmentResponse,
            signaling: SignalingHub::default(),
            turn: None,
            relay_registry: relay_registry::Config::default(),
            relay_registration_key: None,
            relay_websocket_url: None,
            relay_websocket: None,
            virtual_lan_hub: virtual_lan::TunnelHub::default(),
            webssh_hub: mdns_ssh::WebSshHub::default(),
            relay_runtime: relay_registry::RelayRuntimeHub::default(),
            ssh_gateway_host: "ssh.aixnn.com".into(),
            ssh_gateway_port: 2222,
            primary_proof_cache: primary_device::ProofCache::default(),
        }
    }

    #[tokio::test]
    async fn pending_temporary_connection_guard_revokes_offer_on_drop() {
        let state = test_app_state();
        let (tx, mut rx) = mpsc::channel(4);
        let (cancel_tx, _cancel_rx) = mpsc::unbounded_channel();
        let connection = Uuid::new_v4();
        let direct_session_id = Uuid::new_v4();
        {
            let mut peers = state.signaling.inner.lock().await;
            peers.devices.insert(
                "000123456789".into(),
                DeviceSignalPeer {
                    connection,
                    sender: tx,
                    cancellation: cancel_tx,
                    receiver: ReceiverAdvertisement::default(),
                },
            );
        }
        let queued = state
            .signaling
            .queue_direct_offer_with_deadline_support(
                "000123456789",
                direct_session_id,
                json!({"type": "direct_offer", "direct_session_id": direct_session_id}),
                false,
            )
            .await
            .unwrap();
        let _offer = rx.recv().await.unwrap();
        assert!(state
            .signaling
            .inner
            .lock()
            .await
            .direct_offer_acks
            .contains_key(&(queued.0, direct_session_id)));
        {
            let _guard = PendingTemporaryConnectionGuard {
                db: state.db.clone(),
                signaling: state.signaling.clone(),
                device_id: "000123456789".into(),
                account: None,
                dual_confirmation: false,
                access_id: Uuid::new_v4(),
                direct_session_id,
                queued_connection: Some(queued.0),
                armed: true,
            };
        }
        let revoke = tokio::time::timeout(StdDuration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let Message::Text(text) = revoke else {
            panic!("expected direct_revoke text frame");
        };
        let payload: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(payload["type"], "direct_revoke");
        assert_eq!(payload["direct_session_id"], direct_session_id.to_string());
        assert!(!state
            .signaling
            .inner
            .lock()
            .await
            .direct_offer_acks
            .contains_key(&(queued.0, direct_session_id)));
    }
    #[tokio::test]
    async fn only_rendezvous_route_accepts_websocket_upgrades() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, router(test_app_state()))
                .await
                .unwrap();
        });
        let (canonical, unexpected, missing) = tokio::task::spawn_blocking(move || {
            use std::io::{Read, Write};
            let request = |origin: Option<&str>| {
                let mut stream = std::net::TcpStream::connect(address).unwrap();
                let origin = origin
                    .map(|origin| format!("Origin: {origin}\r\n"))
                    .unwrap_or_default();
                stream
                    .write_all(
                        format!(
                            "GET /v1/rendezvous/ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n{origin}Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .unwrap();
                let mut buffer = [0; 1024];
                let read = stream.read(&mut buffer).unwrap();
                String::from_utf8_lossy(&buffer[..read]).into_owned()
            };
            (
                request(Some("https://aixnn.com")),
                request(Some("https://unexpected.example")),
                request(None),
            )
        })
        .await
        .unwrap();
        server.abort();
        assert!(canonical.starts_with("HTTP/1.1 101"));
        assert!(unexpected.starts_with("HTTP/1.1 403"));
        assert!(missing.starts_with("HTTP/1.1 101"));

        let app = router(test_app_state());
        let response = app
            .clone()
            .oneshot(websocket_request(
                "/v1/relay/00000000-0000-0000-0000-000000000000",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let response = app
            .clone()
            .oneshot(websocket_request("/v1/auth/login"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        let response = app.oneshot(websocket_request("/v1/unknown")).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
    struct SignalTestSink {
        blocked: bool,
        messages: Vec<Message>,
    }

    impl Sink<Message> for SignalTestSink {
        type Error = ();
        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn start_send(
            mut self: std::pin::Pin<&mut Self>,
            item: Message,
        ) -> Result<(), Self::Error> {
            self.messages.push(item);
            Ok(())
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            if self.blocked {
                std::task::Poll::Pending
            } else {
                std::task::Poll::Ready(Ok(()))
            }
        }
        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn rendezvous_write_can_be_cancelled_while_peer_does_not_read() {
        let (cancel, receiver) = mpsc::unbounded_channel();
        let mut cancellation = Some(receiver);
        let mut sink = SignalTestSink {
            blocked: true,
            messages: Vec::new(),
        };
        let sender = tokio::spawn(async move {
            tokio::time::sleep(StdDuration::from_millis(10)).await;
            cancel.send(()).unwrap();
        });
        let result = tokio::time::timeout(
            StdDuration::from_secs(1),
            write_rendezvous_message(
                &mut sink,
                Message::Text("pending".into()),
                &mut cancellation,
                StdDuration::from_secs(60),
            ),
        )
        .await
        .expect("replacement must cancel the stalled writer");
        assert!(!result);
        assert_eq!(
            sink.messages.len(),
            1,
            "cancellation occurred during flushing"
        );
        sender.await.unwrap();
    }

    #[tokio::test]
    async fn rendezvous_write_times_out_without_replacement() {
        let mut sink = SignalTestSink {
            blocked: true,
            messages: Vec::new(),
        };
        let result = tokio::time::timeout(
            StdDuration::from_secs(1),
            write_rendezvous_message(
                &mut sink,
                Message::Text("pending".into()),
                &mut None,
                StdDuration::from_millis(20),
            ),
        )
        .await
        .expect("slow peer must not retain the writer indefinitely");
        assert!(!result);
    }

    #[tokio::test]
    async fn rendezvous_pending_lease_does_not_block_revocation_or_cancellation() {
        let (tx, mut rx) = mpsc::channel(2);
        let (cancel, listener) = mpsc::unbounded_channel();
        let mut cancellation = Some(listener);
        let mut sink = SignalTestSink {
            blocked: false,
            messages: Vec::new(),
        };
        tx.try_send(Message::Text("revoke".into())).unwrap();
        let writer = rendezvous_until_heartbeat(
            &mut sink,
            &mut rx,
            &mut cancellation,
            std::future::pending(),
        );
        let interrupt = async {
            while tx.capacity() != 2 {
                tokio::task::yield_now().await;
            }
            cancel.send(()).unwrap();
        };
        let (ok, _) = tokio::time::timeout(StdDuration::from_secs(1), async {
            tokio::join!(biased; writer, interrupt)
        })
        .await
        .unwrap();
        assert!(!ok);
        assert!(matches!(sink.messages.as_slice(), [Message::Text(s)] if s=="revoke"));
    }

    #[tokio::test]
    async fn rendezvous_heartbeat_requires_a_confirmed_lease() {
        let (_tx, mut rx) = mpsc::channel(1);
        let mut sink = SignalTestSink {
            blocked: false,
            messages: Vec::new(),
        };
        for valid in [false, true] {
            assert_eq!(
                rendezvous_until_heartbeat(&mut sink, &mut rx, &mut None, async { valid }).await,
                valid
            );
        }
        assert!(
            matches!(sink.messages.as_slice(), [Message::Text(s)] if s.contains("signal_keepalive"))
        );
    }

    #[tokio::test]
    #[ignore = "requires DATABASE_URL PostgreSQL; only uses rollback-scoped temporary tables"]
    async fn rendezvous_presence_renewal_preserves_newer_and_stale_routes() {
        use sqlx::executor::Executor;
        let db = PgPool::connect(&std::env::var("DATABASE_URL").unwrap())
            .await
            .unwrap();
        let mut tx = db.begin().await.unwrap();
        tx.execute("CREATE TEMP TABLE devices(id text PRIMARY KEY,status text) ON COMMIT DROP")
            .await
            .unwrap();
        tx.execute("CREATE TEMP TABLE device_presence(device_id text PRIMARY KEY, receiver_connection_id uuid,updated_at timestamptz,expires_at timestamptz) ON COMMIT DROP").await.unwrap();
        tx.execute("CREATE TEMP TABLE device_endpoint_advertisements(device_id text PRIMARY KEY,receiver_connection_id uuid,expires_at timestamptz) ON COMMIT DROP").await.unwrap();
        let current = Uuid::new_v4();
        let other = Uuid::new_v4();
        tx.execute("INSERT INTO devices VALUES ('host','active')")
            .await
            .unwrap();
        sqlx::query::query("INSERT INTO device_presence VALUES ('host',$1,now(),now())")
            .bind(current)
            .execute(&mut *tx)
            .await
            .unwrap();
        for (caller, owner, ttl, expected, valid) in [
            (other, current, 15, 15, false),
            (current, other, 15, 15, true),
            (current, current, 180, 180, true),
            (current, current, -100, -100, true),
            (current, current, 15, 90, true),
        ] {
            sqlx::query::query("INSERT INTO device_endpoint_advertisements VALUES ('host',$1,now()+$2::int*interval '1 second') ON CONFLICT(device_id) DO UPDATE SET receiver_connection_id=$1,expires_at=EXCLUDED.expires_at")
                .bind(owner).bind(ttl).execute(&mut *tx).await.unwrap();
            let renewed: bool = sqlx::query_scalar::query_scalar(RENEW_RECEIVER)
                .bind("host")
                .bind(caller)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
            assert_eq!(renewed, valid);
            let remaining: i32 = sqlx::query_scalar::query_scalar("SELECT extract(epoch FROM expires_at-now())::integer FROM device_endpoint_advertisements")
                .fetch_one(&mut *tx).await.unwrap();
            assert_eq!(remaining, expected);
        }
        tx.execute("UPDATE devices SET status='disabled'")
            .await
            .unwrap();
        let valid: bool = sqlx::query_scalar::query_scalar(RENEW_RECEIVER)
            .bind("host")
            .bind(current)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert!(!valid);
        tx.rollback().await.unwrap();
    }

    #[tokio::test]
    async fn rendezvous_healthy_writes_keep_message_order() {
        let mut sink = SignalTestSink {
            blocked: false,
            messages: Vec::new(),
        };
        for text in ["first", "second"] {
            assert!(
                write_rendezvous_message(
                    &mut sink,
                    Message::Text(text.into()),
                    &mut None,
                    StdDuration::from_secs(1)
                )
                .await
            );
        }
        let text: Vec<_> = sink
            .messages
            .iter()
            .map(|message| match message {
                Message::Text(text) => text.as_str(),
                _ => panic!("unexpected frame"),
            })
            .collect();
        assert_eq!(text, ["first", "second"]);
    }

    #[tokio::test]
    async fn idle_rendezvous_socket_closes_after_auth_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, router(test_app_state()))
                .await
                .unwrap();
        });
        let close_frame = tokio::task::spawn_blocking(move || {
            use std::io::{Read, Write};
            let mut stream = std::net::TcpStream::connect(address).unwrap();
            stream
                .set_read_timeout(Some(RENDEZVOUS_AUTH_TIMEOUT + StdDuration::from_secs(2)))
                .unwrap();
            stream
                .write_all(b"GET /v1/rendezvous/ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
                .unwrap();
            let mut response = [0; 1024];
            let read = stream.read(&mut response).unwrap();
            assert!(String::from_utf8_lossy(&response[..read]).starts_with("HTTP/1.1 101"));
            let mut close = [0; 2];
            stream.read_exact(&mut close).unwrap();
            close
        })
        .await
        .unwrap();
        server.abort();
        assert_eq!(close_frame, [0x88, 0]);
    }

    #[test]
    fn requested_connection_tool_retains_ai_share_variants() {
        assert_eq!(requested_connection_tool(Some("ai")), Some("ai"));
        assert_eq!(
            requested_connection_tool(Some("ai_share")),
            Some("ai_share")
        );
        assert_eq!(
            requested_connection_tool(Some("aix_control")),
            Some("aix_control")
        );
        assert_eq!(
            requested_connection_tool(Some("control_mcp")),
            Some("control_mcp")
        );
        assert_eq!(requested_connection_tool(Some("unknown")), None);
    }

    #[tokio::test]
    async fn credential_unauthorized_returns_401_with_distinct_error_code() {
        let response = ApiError::CredentialUnauthorized.into_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["error"], "credential_unauthorized");
    }

    #[test]
    fn temporary_connect_policy_distinguishes_verified_codes_from_invitations() {
        for kind in [
            None,
            Some("invitation"),
            Some("auto"),
            Some("password"),
            Some("one_time_code"),
            Some("security_code"),
        ] {
            assert!(validate_temporary_credential_hint(kind).is_ok(), "{kind:?}");
        }
        assert!(matches!(
            validate_temporary_credential_hint(Some("same_account")),
            Err(ApiError::BadRequest(_))
        ));
        assert!(matches!(
            temporary_admission("invitation", None, 1, true, false),
            Err(ApiError::Forbidden)
        ));
        assert_eq!(
            temporary_admission("invitation", None, 1, true, true).unwrap(),
            TemporaryAdmission::PrimaryApproval
        );
        for same_account in [false, true] {
            assert_eq!(
                temporary_admission("invitation", None, 1, false, same_account).unwrap(),
                TemporaryAdmission::LocalConfirmation
            );
            for kind in ["security_code", "password", "one_time_code"] {
                assert_eq!(
                    temporary_admission(kind, Some(1), 1, false, same_account).unwrap(),
                    TemporaryAdmission::VerifiedCode
                );
                assert!(matches!(
                    temporary_admission(kind, None, 1, false, same_account),
                    Err(ApiError::ConnectionConflict("credential_reissue_required"))
                ));
                assert!(matches!(
                    temporary_admission(kind, Some(1), 2, false, same_account),
                    Err(ApiError::ConnectionConflict("credential_reissue_required"))
                ));
            }
        }
    }

    #[test]
    fn migration_0035_allows_headless_cli_form_factor_without_receiver_key() {
        let sql = include_str!("../migrations/0035_headless_cli_form_factor.sql");
        assert!(sql.contains("devices_form_factor_check"));
        assert!(sql.contains("'headless_cli'"));
        assert!(sql.contains("devices_receiver_identity_check"));
        assert!(sql.contains(
            "form_factor IN ('desktop', 'headless_cli') AND receiver_public_key IS NULL"
        ));
    }

    #[tokio::test]
    async fn request_id_middleware_attaches_header_and_enriches_5xx_json() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let app = Router::new()
            .route("/ok", get(|| async { StatusCode::OK }))
            .route("/err", get(|| async { ApiError::Internal }))
            .layer(axum::middleware::from_fn(request_id_middleware));

        // 合法的调用方 x-request-id 应原样透传。
        let ok_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ok")
                    .header("x-request-id", "req-client-42")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        assert_eq!(
            ok_resp
                .headers()
                .get("x-request-id")
                .unwrap()
                .to_str()
                .unwrap(),
            "req-client-42"
        );

        // 500 响应必须同时携带 x-request-id 响应头与 JSON 中的 request_id 字段。
        let err_resp = app
            .oneshot(Request::builder().uri("/err").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(err_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let header_rid = err_resp
            .headers()
            .get("x-request-id")
            .expect("x-request-id header present on 500")
            .to_str()
            .unwrap()
            .to_owned();
        assert!(!header_rid.is_empty());
        let body = axum::body::to_bytes(err_resp.into_body(), 4096)
            .await
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["error"], "internal server error");
        assert_eq!(parsed["request_id"], header_rid);
    }
}
