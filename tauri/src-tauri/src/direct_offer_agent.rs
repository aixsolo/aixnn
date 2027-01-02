//! Device-side WSS direct-offer receiver.
//!
//! The install proof is accepted once from the Rust-only control-plane client,
//! then retained solely by this task for the WSS authentication frame. Direct
//! offers do not contain a bearer token; they only install a narrowly scoped,
//! short-lived CTUN grant binding for a separately pinned QUIC connection.
use crate::ctun::{
    CtunConnection, CtunEndpoint, CtunError, CtunFrame, CtunStreamKind, GrantBinding, GrantRegistry,
};
use crate::desktop_control::DesktopControlGate;
use crate::ssh_ctun::{self, FixedLocalSshExecutor};
use crate::ssh_session::{SshManager, SshTarget};
use crate::tool_response::ToolFailure;
use crate::{domain::PortForwardDestinationPolicy, port_forward};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use futures_util::{stream::FuturesUnordered, Sink, SinkExt, StreamExt};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    net::{lookup_host, TcpStream},
    sync::{mpsc, watch, Notify},
};
use tokio_tungstenite::{
    client_async_tls_with_config,
    tungstenite::{
        client::IntoClientRequest,
        error::{Error as WsError, UrlError},
        handshake::client::Response,
        http::{header::ORIGIN, HeaderValue, Request, Uri},
        protocol::WebSocketConfig,
        Message,
    },
    MaybeTlsStream, WebSocketStream,
};

const MAX_ENDPOINT_CONNECTIONS: usize = 32;
const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(5);
const SIGNAL_QUEUE_CAPACITY: usize = 64;
const SIGNAL_START_TIMEOUT: Duration = Duration::from_secs(25);
const SIGNAL_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const RENDEZVOUS_CONNECT_STAGGER: Duration = Duration::from_millis(250);

// Keep the stop receiver in the write select, rather than only in the outer
// event loop: a peer that stops reading must not trap shutdown in sink.send.
async fn send_signal<S: Sink<Message> + Unpin>(
    sink: &mut S,
    message: Message,
    stop: &mut watch::Receiver<bool>,
) -> Result<(), ()> {
    if *stop.borrow() {
        return Err(());
    }
    tokio::select! {
        biased;
        _ = stop.changed() => Err(()),
        result = tokio::time::timeout(SIGNAL_WRITE_TIMEOUT, sink.send(message)) => {
            result.map_err(|_| ())?.map_err(|_| ())
        }
    }
}

#[derive(Clone)]
pub struct DeviceWssCredentials {
    pub(crate) account_epoch: Arc<AtomicBool>,
    pub(crate) identity: Option<crate::domain::ResidentSshPolicy>,
    pub url: String,
    pub device_id: String,
    pub install_proof: String,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectionPermissions {
    pub desktop: bool,
    #[serde(default)]
    pub audio: bool,
    #[serde(default)]
    pub microphone: bool,
    #[serde(default)]
    pub voice: bool,
    #[serde(default)]
    pub collaboration: bool,
    #[serde(default)]
    pub camera: bool,
    #[serde(default)]
    pub mirror: bool,
    #[serde(default)]
    pub screenshot: bool,
    #[serde(default)]
    pub mouse: bool,
    #[serde(default)]
    pub keyboard: bool,
    pub clipboard: bool,
    pub files: bool,
    pub ssh: bool,
    #[serde(default)]
    pub network: bool,
    #[serde(default)]
    pub forward: bool,
    #[serde(default)]
    pub usb: bool,
    #[serde(default)]
    pub ai_share: bool,
    /// 允许主控端通过 CTUN `Control`（`AXMC1\n`）透传调用本机已启用的 `aix-control` MCP 工具。
    #[serde(default)]
    pub aix_control: bool,
}
impl ConnectionPermissions {
    fn transport_streams(self, candidates: &[CtunStreamKind]) -> Vec<CtunStreamKind> {
        candidates
            .iter()
            .copied()
            .filter(|kind| {
                // Legacy tool frames return typed permission errors on the
                // shared connection. Dedicated hubs need approval at ingress.
                !matches!(
                    kind,
                    CtunStreamKind::TcpForward | CtunStreamKind::Usb | CtunStreamKind::NetworkProxy
                ) || self.allows(*kind)
            })
            .collect()
    }
    fn allows_input(self, event: &crate::ctun::DesktopInputEvent) -> bool {
        match event {
            crate::ctun::DesktopInputEvent::Key { .. } => self.keyboard,
            _ => self.mouse,
        }
    }
    fn allows_system_action(self, action: crate::remote_host_control::HostSystemAction) -> bool {
        use crate::remote_host_control::HostSystemAction::*;
        match action {
            OpenDisplaySettings => self.desktop,
            OpenSoundSettings => self.desktop || self.audio,
            LockScreen | TaskManager | CtrlAltDel | SignOut | Sleep | Restart | Shutdown => {
                self.desktop && self.keyboard
            }
        }
    }
    fn allows_capture(self, screenshot: bool) -> bool {
        if screenshot {
            self.screenshot
        } else {
            self.desktop
        }
    }
    fn allows(self, kind: CtunStreamKind) -> bool {
        match kind {
            CtunStreamKind::Control => true,
            CtunStreamKind::Terminal => self.ssh,
            CtunStreamKind::NetworkProxy => self.network,
            CtunStreamKind::TcpForward => self.forward || self.ai_share,
            CtunStreamKind::Usb => self.usb,
            CtunStreamKind::Sftp => self.files,
            CtunStreamKind::Media => {
                self.desktop
                    || self.screenshot
                    || self.audio
                    || self.microphone
                    || self.camera
                    || self.mirror
                    || self.voice
                    || self.collaboration
            }
            CtunStreamKind::DesktopInput => self.mouse || self.keyboard,
            CtunStreamKind::Clipboard => self.clipboard,
            _ => false,
        }
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct ActiveConnectionStatus {
    pub session_id: String,
    pub requester: Option<String>,
    pub capability: String,
    /// 记录发起连接时声明的目标工具（如 desktop/files/terminal/mirror/ai_share），用于在未授予显式权限或兜底展示连接内容。
    pub requested_tool: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub connection_permissions: Option<ConnectionPermissions>,
}
#[derive(Clone, Debug, Serialize)]
pub struct DirectOfferStatus {
    pub active_connections: Vec<ActiveConnectionStatus>,
    pub connection_permissions: Option<ConnectionPermissions>,
    pub pending_requester: Option<String>,
    pub active_requester: Option<String>,
    pub running: bool,
    /// True only after the authenticated signaling server has acknowledged this
    /// device connection or sent a keepalive within the liveness window.
    pub ready: bool,
    pub active_direct_session: Option<String>,
    pub pending_direct_session: Option<String>,
    pub pending_capability: Option<String>,
    pub pending_requested_tool: Option<String>,
    pub pending_one_time_invitation: bool,
    pub pending_remember_device_id: Option<String>,
    pub pending_remember_device_name: Option<String>,
    pub pending_expires_at: Option<DateTime<Utc>>,
    pub capability: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub transport: &'static str,
    pub desktop_consent: bool,
    pub clipboard_consent: bool,
    pub unattended_access_enabled: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct LocalEndpointStatus {
    pub running: bool,
    pub state: &'static str,
    pub candidate_count: usize,
    pub candidate: Option<String>,
    pub certificate_fingerprint: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub reachability: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct BrowserLocalEndpointStatus {
    pub running: bool,
    pub state: &'static str,
    pub candidate_count: usize,
    pub expires_at: Option<DateTime<Utc>>,
    pub reachability: &'static str,
    pub cleanup_pending: bool,
}

impl From<LocalEndpointStatus> for BrowserLocalEndpointStatus {
    fn from(status: LocalEndpointStatus) -> Self {
        Self {
            running: status.running,
            state: status.state,
            candidate_count: status.candidate_count,
            expires_at: status.expires_at,
            reachability: status.reachability,
            cleanup_pending: false,
        }
    }
}

struct LocalEndpointRuntime {
    stopped: bool,
    retired: bool,
    lease_until: DateTime<Utc>,
    connections: Vec<CtunConnection>,
}

pub struct LocalEndpointService {
    agent: DirectOfferAgent,
    endpoint: Arc<CtunEndpoint>,
    relay_endpoint: Option<Arc<CtunEndpoint>>,
    runtime: Arc<Mutex<LocalEndpointRuntime>>,
    candidate: SocketAddr,
    candidates: Vec<SocketAddr>,
    certificate_der_b64: String,
    fingerprint: String,
    expires_at: DateTime<Utc>,
    relay: Option<(SocketAddr, String)>,
    turn_candidate: Option<SocketAddr>,
    forwards: Arc<std::sync::RwLock<HashMap<String, port_forward::ForwardDestination>>>,
    pub(crate) allow_public_sources: bool,
}
#[derive(Clone, Debug, Deserialize)]
struct WireOffer {
    #[serde(rename = "type")]
    kind: String,
    direct_session_id: String,
    access_grant_id: String,
    capability: String,
    nonce: String,
    expires_at: DateTime<Utc>,
    #[serde(default)]
    accept_by: Option<DateTime<Utc>>,
    #[serde(default)]
    requires_local_confirmation: bool,
    #[serde(default)]
    owner_account_id: Option<String>,
    #[serde(default)]
    same_account: bool, // Authenticated control plane compared actor to locked device owner.
    #[serde(default)]
    requester_account_id: Option<String>,
    // Display only. Older clients must not mistake a manual request for owner auto-approval.
    #[serde(default)]
    manual_requester_account_id: Option<String>,
    #[serde(default)]
    primary_can_approve: bool,
    #[serde(default)]
    remember_device_id: Option<String>,
    #[serde(default)]
    remember_device_name: Option<String>,
    #[serde(default)]
    credential_kind: Option<String>,
    #[serde(default)]
    requested_tool: Option<String>,
    #[serde(default)]
    allowed_username: Option<String>,
}
#[derive(Deserialize)]
struct WireRevoke {
    #[serde(rename = "type")]
    kind: String,
    direct_session_id: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResidentTool {
    Ssh,
    Forward,
    Usb,
}

#[derive(Clone, Copy, Debug, Default)]
struct ResidentAllowances {
    ssh: bool,
    forward: bool,
    usb: bool,
}

#[derive(Clone)]
struct ActiveOffer {
    resident_tool: Option<ResidentTool>,
    media_authorizations: [Arc<AtomicBool>; 6],
    forward_allowed: Arc<AtomicBool>,
    ai_allowed: Arc<AtomicBool>,
    credential_kind: Option<String>,
    allowed_ssh_username: Option<String>,
    requested_tool: Option<String>,
    permissions: Option<ConnectionPermissions>,
    requester: Option<String>,
    session_id: String,
    capability: String,
    expires_at: DateTime<Utc>,
    binding: GrantBinding,
    generation: u64,
    ever_connected: bool,
}
#[derive(Default)]
struct Inner {
    connection_methods: crate::connection_auth::ConnectionMethods,
    running: bool,
    stop: Option<watch::Sender<bool>>,
    active: HashMap<String, ActiveOffer>,
    pending: HashMap<String, (WireOffer, u64)>,
    signal_tx: Option<mpsc::Sender<String>>,
    /// Set only by an authenticated server acknowledgement or keepalive.
    signal_ready: bool,
    last_signal_at: Option<Instant>,
    signal_generation: u64,
    generation: u64,
    desktop_consent: bool,
    clipboard_consent: bool,
    unattended_access_enabled: bool,
    resident_policy: Option<crate::domain::ResidentSshPolicy>,
    resident_forward_policy: Option<crate::domain::ResidentSshPolicy>,
    resident_usb_policy: Option<crate::domain::ResidentSshPolicy>,
    signal_identity: Option<crate::domain::ResidentSshPolicy>,
    account_epoch: Option<Arc<AtomicBool>>,
    install_proof: Option<String>,
    signal_url: Option<String>,
    signal_device_id: Option<String>,
}

/// Caps concurrent browser WebSSH shells per target endpoint to preserve host stability.
#[derive(Clone)]
struct WebSshPermits(Arc<tokio::sync::Semaphore>);

impl Default for WebSshPermits {
    fn default() -> Self {
        Self(Arc::new(tokio::sync::Semaphore::new(8)))
    }
}

#[derive(Clone, Default)]
pub struct DirectOfferAgent {
    registry: Arc<GrantRegistry>,
    ssh_manager: Arc<Mutex<Option<Arc<SshManager>>>>,
    inner: Arc<Mutex<Inner>>,
    /// Accepted direct connections grouped by their exact short-lived binding.
    /// Revocation closes only the affected peers before clearing their grant.
    connections: Arc<Mutex<HashMap<GrantBinding, Vec<CtunConnection>>>>,
    desktop_gate: Arc<DesktopControlGate>,
    terminals: Arc<crate::interactive_terminal::TerminalManager>,
    files: Arc<crate::device_files::DeviceFiles>,
    audio: Arc<crate::remote_audio::AudioManager>,
    voice: Arc<crate::remote_voice::VoiceManager>,
    collaboration: Arc<crate::remote_collaboration::CollaborationManager>,
    usb_policy: Arc<Mutex<crate::remote_usb::UsbPolicy>>,
    camera: Arc<crate::remote_camera::CameraManager>,
    mirror: Arc<crate::remote_mirror::MirrorManager>,
    host_control: Arc<crate::remote_host_control::HostControlManager>,
    /// Shared built-in SSH server handling CTUN-authorized SSH tunnel streams.
    embedded_sshd: Arc<Mutex<Arc<crate::embedded_sshd::EmbeddedSshServer>>>,
    ai_share: Arc<Mutex<Option<crate::ai_share::AiShareState>>>,
    /// 受管 `aix-control` 组件状态（仅在本地启用且会话获授 `aix_control` 权限时放行 `AXMC1\n`）。
    aix_control: Arc<Mutex<Option<crate::aix_control_sidecar::AixControlSidecarState>>>,
    webssh_permits: WebSshPermits,
    webssh_stop: Arc<Mutex<Option<watch::Sender<bool>>>>,
    mdns_ssh_cancels: Arc<crate::webssh_agent::MdnsSshCancelRegistry>,
    /// Broadcasts transitions in WSS readiness/connectivity (`signal_ready` becoming true or
    /// `signal_connection_ended`), because control plane deletes `device_endpoint_advertisements`
    /// on disconnect and maintenance must wake immediately to reconnect/republish.
    signal_state_changed: Arc<Notify>,
}
#[derive(Debug, thiserror::Error)]
pub enum DirectOfferError {
    #[error("direct-offer agent is already running")]
    AlreadyRunning,
    #[error("control-plane direct-offer credentials are unavailable")]
    CredentialsUnavailable,
    #[error("direct-offer payload is malformed, expired, or has an unsupported capability")]
    InvalidOffer,
    #[error("direct-offer agent state is unavailable")]
    State,
    #[error("direct-offer agent is not ready; wait for control-plane authentication or keepalive")]
    NotReady,
}

type RendezvousWsResult<T> = Result<T, Box<WsError>>;
type RendezvousWsConnection = (WebSocketStream<MaybeTlsStream<TcpStream>>, Response);

fn native_rendezvous_request(url: &str) -> RendezvousWsResult<Request<()>> {
    let mut request = url.into_client_request()?;
    request
        .headers_mut()
        .insert(ORIGIN, HeaderValue::from_static("https://aixnn.com"));
    Ok(request)
}

async fn connect_native_rendezvous(url: &str) -> RendezvousWsResult<RendezvousWsConnection> {
    connect_native_rendezvous_with_config(url, None, true).await
}

pub(crate) async fn connect_native_rendezvous_with_config(
    url: &str,
    config: Option<WebSocketConfig>,
    include_browser_origin: bool,
) -> RendezvousWsResult<RendezvousWsConnection> {
    crate::tls::initialize();
    let uri = url.parse::<Uri>().map_err(WsError::from)?;
    let default_port = match uri.scheme_str() {
        Some("wss") => 443,
        Some("ws") => 80,
        _ => return Err(WsError::Url(UrlError::UnsupportedUrlScheme).into()),
    };
    let host = uri.host().ok_or(WsError::Url(UrlError::NoHostName))?;
    // The tuple resolver expects IPv6 literals without URI brackets.
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let port = uri.port_u16().unwrap_or(default_port);
    let direct = async {
        let addresses: Vec<_> = lookup_host((host, port))
            .await
            .map_err(WsError::from)?
            .collect();
        race_rendezvous(&addresses, |addr| async move {
            let socket = TcpStream::connect(addr).await.map_err(WsError::from)?;
            upgrade_native_rendezvous(url, socket, config, include_browser_origin).await
        })
        .await
    };
    if default_port != 443 || port != 443 || !host.eq_ignore_ascii_case("aixnn.com") {
        return direct.await;
    }
    let fallback = async {
        tokio::time::sleep(RENDEZVOUS_CONNECT_STAGGER).await;
        let socket = crate::network_proxy::local_signaling_tunnel().await?;
        upgrade_native_rendezvous(url, socket, config, include_browser_origin).await.ok()
    };
    tokio::pin!(direct, fallback);
    // Race through the authenticated TLS upgrade only. No credentials or
    // device messages are sent until the winning socket has been selected.
    tokio::select! {
        biased;
        result = &mut direct => match result {
            Ok(socket) => Ok(socket),
            Err(error) => fallback.await.ok_or(error),
        },
        result = &mut fallback => match result {
            Some(socket) => Ok(socket),
            None => direct.await,
        },
    }
}

async fn upgrade_native_rendezvous(
    url: &str,
    socket: TcpStream,
    config: Option<WebSocketConfig>,
    include_browser_origin: bool,
) -> RendezvousWsResult<RendezvousWsConnection> {
    // Each attempt gets a fresh WebSocket key, but always uses the original
    // URL for SNI, certificate verification, Host and path. The Mesh role
    // requires the native handshake without the legacy browser Origin.
    let request = if include_browser_origin {
        native_rendezvous_request(url)?
    } else {
        url.into_client_request()?
    };
    client_async_tls_with_config(request, socket, config, None)
        .await
        .map_err(Box::new)
}

async fn race_rendezvous<T, F>(
    addresses: &[SocketAddr],
    mut connect: impl FnMut(SocketAddr) -> F,
) -> RendezvousWsResult<T>
where
    F: Future<Output = RendezvousWsResult<T>>,
{
    // Respect resolver preference for the first attempt and within each
    // family, but try the other family before a second preferred address.
    let prefer_v6 = addresses.first().is_some_and(SocketAddr::is_ipv6);
    let mut preferred = addresses
        .iter()
        .copied()
        .filter(|a| a.is_ipv6() == prefer_v6);
    let mut alternate = addresses
        .iter()
        .copied()
        .filter(|a| a.is_ipv6() != prefer_v6);
    let mut preferred_turn = true;
    let mut candidates = std::iter::from_fn(|| {
        let candidate = if preferred_turn {
            preferred.next().or_else(|| alternate.next())
        } else {
            alternate.next().or_else(|| preferred.next())
        };
        preferred_turn = !preferred_turn;
        candidate
    })
    .peekable();

    let mut in_flight = FuturesUnordered::new();
    let mut next_attempt = tokio::time::Instant::now();
    let mut last_error = Box::new(WsError::Io(io::Error::new(
        io::ErrorKind::InvalidInput,
        "no rendezvous addresses",
    )));
    loop {
        // Don't wait for the stagger if every outstanding attempt failed.
        if in_flight.is_empty() {
            let Some(addr) = candidates.next() else {
                return Err(last_error);
            };
            in_flight.push(connect(addr));
            next_attempt = tokio::time::Instant::now() + RENDEZVOUS_CONNECT_STAGGER;
        }
        tokio::select! {
            biased;
            Some(result) = in_flight.next() => match result {
                // The remaining attempts (including their sockets) are dropped on success or cancellation.
                Ok(socket) => return Ok(socket),
                Err(error) => last_error = error,
            },
            _ = tokio::time::sleep_until(next_attempt), if candidates.peek().is_some() => {
                if let Some(addr) = candidates.next() {
                    in_flight.push(connect(addr));
                    next_attempt = tokio::time::Instant::now() + RENDEZVOUS_CONNECT_STAGGER;
                }
            }
        }
    }
}

fn permissions_for_requested_tool(tool: Option<&str>) -> Option<ConnectionPermissions> {
    Some(match tool {
        Some("forward") => ConnectionPermissions {
            forward: true,
            ..Default::default()
        },
        Some("ai_share" | "ai") => ConnectionPermissions {
            ai_share: true,
            ..Default::default()
        },
        Some("aix_control" | "control_mcp") => ConnectionPermissions {
            aix_control: true,
            ..Default::default()
        },
        Some("usb") => ConnectionPermissions {
            usb: true,
            ..Default::default()
        },
        Some("proxy") => ConnectionPermissions {
            network: true,
            ..Default::default()
        },
        Some("terminal") => ConnectionPermissions {
            ssh: true,
            ..Default::default()
        },
        Some("files") => ConnectionPermissions {
            files: true,
            ..Default::default()
        },
        Some("mirror") => ConnectionPermissions {
            mirror: true,
            ..Default::default()
        },
        Some("view") => ConnectionPermissions {
            desktop: true,
            screenshot: true,
            ..Default::default()
        },
        Some("camera") => ConnectionPermissions {
            camera: true,
            ..Default::default()
        },
        Some("microphone" | "voice") => ConnectionPermissions {
            audio: true,
            voice: true,
            microphone: true,
            ..Default::default()
        },
        Some("desktop") => ConnectionPermissions {
            collaboration: true,
            clipboard: true,
            desktop: true,
            screenshot: true,
            mouse: true,
            keyboard: true,
            ..Default::default()
        },
        _ => return None,
    })
}

fn owner_tool_permissions(tool: Option<&str>) -> Option<ConnectionPermissions> {
    let mut permissions = permissions_for_requested_tool(tool)?;
    if tool == Some("desktop") {
        permissions.audio = true;
    }
    Some(permissions)
}

impl WireOffer {
    // The control plane provides the installation identity only for verified
    // same-account manual offers. Never infer eligibility from display names.
    fn remember_device(&self) -> Option<&str> {
        if self.capability != "device.connect"
            || self.credential_kind.as_deref() != Some("invitation")
            || !self.requires_local_confirmation
            || self.manual_requester_account_id.is_none()
            || self.requester_account_id.is_some()
            || matches!(self.requested_tool.as_deref(), Some("usb" | "ai_share" | "ai"))
        {
            return None;
        }
        owner_tool_permissions(self.requested_tool.as_deref())?;
        self.remember_device_id.as_deref().filter(|id| !id.is_empty())
    }

    fn accept_deadline(&self) -> DateTime<Utc> {
        self.accept_by.map_or(self.expires_at, |deadline| deadline.min(self.expires_at))
    }

    fn pending_requester(&self) -> Option<String> {
        self.requester_account_id.clone().or_else(|| self.manual_requester_account_id.clone())
    }

    fn owner_connection(&self) -> bool {
        self.capability == "device.connect"
            && self.same_account
            && self.owner_account_id.as_deref().is_some_and(|id| {
                !id.is_empty() && self.requester_account_id.as_deref() == Some(id)
            })
    }
}
fn is_usb_offer(offer: &WireOffer) -> bool {
    offer.capability == "usb.control"
        || (offer.capability == "device.connect"
            && offer.requested_tool.as_deref() == Some("usb"))
}

/// 当开启共享的平台收到 USB 请求但本机尚未批准任何 USB 设备时，取消静默自动通过并回退到本地确认弹窗，
/// 避免“后台自动放行连接却立即在 USB 通道返回 Wire::Denied”让用户无处确认。
fn auto_permissions_with_usb_policy(
    offer: &WireOffer,
    resident: ResidentAllowances,
    usb_sharing_supported: bool,
    usb_policy_ready: bool,
) -> Option<Option<ConnectionPermissions>> {
    if is_usb_offer(offer) && usb_sharing_supported && !usb_policy_ready {
        return None;
    }
    auto_permissions(offer, resident)
}

// Only server-generated offers arrive on the authenticated device signal channel.
// An account label alone (including one seen on a previous offer) is never proof.
fn auto_permissions(
    offer: &WireOffer,
    resident: ResidentAllowances,
) -> Option<Option<ConnectionPermissions>> {
    if !offer.requires_local_confirmation
        || offer
            .requester_account_id
            .as_deref()
            .is_none_or(str::is_empty)
    {
        return None;
    }
    let owner_connection = offer.owner_connection();
    let token_ssh_admission = offer.credential_kind.as_deref() == Some("mdns_ssh_token")
        && offer.capability == "ssh.terminal";
    let security_code = offer.credential_kind.as_deref() == Some("security_code");
    let resident_ssh_admission = resident.ssh
        && security_code
        && (offer.capability == "ssh.terminal"
            || (offer.capability == "device.connect"
                && offer.requested_tool.as_deref() == Some("terminal")));
    let resident_forward_admission = resident.forward
        && security_code
        && (offer.capability == "port.forward"
            || (offer.capability == "device.connect"
                && offer.requested_tool.as_deref() == Some("forward")));
    let resident_usb_admission = resident.usb
        && security_code
        && (offer.capability == "usb.control"
            || (offer.capability == "device.connect"
                && offer.requested_tool.as_deref() == Some("usb")));
    if !owner_connection
        && !token_ssh_admission
        && !resident_ssh_admission
        && !resident_forward_admission
        && !resident_usb_admission
    {
        return None;
    }
    if offer.capability == "device.connect" {
        offer.credential_kind.as_ref()?;
        let tool = offer.requested_tool.as_deref();
        let permissions = if owner_connection {
            owner_tool_permissions(tool)?
        } else {
            permissions_for_requested_tool(tool)?
        };
        Some(Some(permissions))
    } else {
        Some(None)
    }
}

fn scope(capability: &str) -> Option<&'static [CtunStreamKind]> {
    Some(match capability {
        "device.connect" => &[
            CtunStreamKind::TcpForward,
            CtunStreamKind::Usb,
            CtunStreamKind::NetworkProxy,
            CtunStreamKind::Control,
            CtunStreamKind::Terminal,
            CtunStreamKind::Sftp,
            CtunStreamKind::Media,
            CtunStreamKind::DesktopInput,
            CtunStreamKind::Clipboard,
        ],
        "ssh.terminal" => &[CtunStreamKind::Control, CtunStreamKind::Terminal],
        "sftp.read" | "sftp.write" => &[CtunStreamKind::Control, CtunStreamKind::Sftp],
        "port.forward" => &[CtunStreamKind::Control, CtunStreamKind::TcpForward],
        "network.proxy" => &[CtunStreamKind::Control, CtunStreamKind::NetworkProxy],
        "usb.control" => &[CtunStreamKind::Control, CtunStreamKind::Usb],
        "screen.share" => &[CtunStreamKind::Control, CtunStreamKind::Media],
        "desktop.control" => &[
            CtunStreamKind::Control,
            CtunStreamKind::Media,
            CtunStreamKind::DesktopInput,
        ],
        "clipboard.read" | "clipboard.write" => {
            &[CtunStreamKind::Control, CtunStreamKind::Clipboard]
        }
        _ => return None,
    })
}

fn consent_receipt(
    install_proof: Option<&str>,
    session_id: &str,
    decision: &str,
) -> Option<String> {
    let proof = install_proof?;
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(proof.as_bytes()).ok()?;
    mac.update(format!("aixnn-consent-v1\n{session_id}\n{decision}").as_bytes());
    Some(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

fn consent_message(message_type: &str, session_id: &str, install_proof: Option<&str>) -> String {
    let decision = match message_type {
        "direct_offer_ack" => "allow",
        "direct_offer_ack_always" => "allow_always",
        _ => "reject",
    };
    let mut message = json!({
        "type": message_type,
        "direct_session_id": session_id,
    });
    if let Some(receipt) = consent_receipt(install_proof, session_id, decision) {
        message["consent_receipt"] = serde_json::Value::String(receipt);
    }
    message.to_string()
}
fn valid_id(value: &str, expected: usize) -> bool {
    value.len() == expected && value.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}
/// 统一校验并归一化所有支持的 `device.connect` 工具标识，确保 9 大工具与多媒体辅助功能有一致映射。
fn supported_requested_tool(tool: &str) -> Option<&'static str> {
    match tool {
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
        "ai" => Some("ai"),
        "ai_share" => Some("ai_share"),
        "aix_control" => Some("aix_control"),
        "control_mcp" => Some("control_mcp"),
        _ => None,
    }
}

fn parse_offer(text: &str) -> Result<WireOffer, DirectOfferError> {
    let offer: WireOffer =
        serde_json::from_str(text).map_err(|_| DirectOfferError::InvalidOffer)?;
    // The connection scope can carry either a durable sentinel or a finite
    // credential deadline, independently of the shorter acceptance window.
    let now = Utc::now();
    let expiry_allowed = if offer.capability == "device.connect" {
        offer.expires_at <= now + chrono::Duration::hours(24)
            || offer.expires_at.to_rfc3339() == "9999-12-31T23:59:59+00:00"
    } else {
        offer.expires_at <= now + chrono::Duration::minutes(6)
    };
    if offer.kind != "direct_offer"
        || !valid_id(&offer.direct_session_id, 36)
        || !valid_id(&offer.access_grant_id, 36)
        || offer.nonce.len() < 16
        || offer.nonce.len() > 512
        || offer.accept_deadline() <= now
        || !expiry_allowed
        || scope(&offer.capability).is_none()
    {
        return Err(DirectOfferError::InvalidOffer);
    }
    Ok(offer)
}
fn parse_revoke(text: &str) -> Result<WireRevoke, DirectOfferError> {
    let revoke: WireRevoke =
        serde_json::from_str(text).map_err(|_| DirectOfferError::InvalidOffer)?;
    if revoke.kind != "direct_revoke" || !valid_id(&revoke.direct_session_id, 36) {
        return Err(DirectOfferError::InvalidOffer);
    }
    Ok(revoke)
}
impl Inner {
    fn current_account_epoch(&self) -> bool {
        self.account_epoch
            .as_ref()
            .is_none_or(|epoch| epoch.load(Ordering::Acquire))
    }
    fn resident_matches(
        &self,
        policy: Option<&crate::domain::ResidentSshPolicy>,
        offer: &WireOffer,
    ) -> bool {
        policy.is_some_and(|p| {
            Some(p) == self.signal_identity.as_ref()
                && offer.owner_account_id.as_deref() == Some(&p.owner)
                && self
                    .account_epoch
                    .as_ref()
                    .is_some_and(|epoch| epoch.load(Ordering::Acquire))
        })
    }
    fn resident_allowances(&self, offer: &WireOffer) -> ResidentAllowances {
        ResidentAllowances {
            ssh: self.resident_matches(self.resident_policy.as_ref(), offer),
            forward: self.resident_matches(self.resident_forward_policy.as_ref(), offer),
            usb: self.resident_matches(self.resident_usb_policy.as_ref(), offer),
        }
    }

    #[cfg(test)]
    fn latest_active(&self) -> Option<&ActiveOffer> {
        self.active.values().max_by_key(|a| a.generation)
    }
    fn binding_active(&self, binding: &GrantBinding) -> Option<&ActiveOffer> {
        if !self.current_account_epoch() {
            return None;
        }
        self.active
            .values()
            .find(|a| a.binding == *binding && a.expires_at > Utc::now())
    }
}
impl DirectOfferAgent {
    pub(crate) fn set_embedded_sshd(&self, server: Arc<crate::embedded_sshd::EmbeddedSshServer>) {
        if let Ok(mut guard) = self.embedded_sshd.lock() {
            *guard = server;
        }
    }

    pub(crate) fn set_ai_share(&self, state: crate::ai_share::AiShareState) {
        if let Ok(mut guard) = self.ai_share.lock() {
            *guard = Some(state);
        }
    }

    fn ai_share(&self) -> Option<crate::ai_share::AiShareState> {
        self.ai_share.lock().ok().and_then(|g| g.clone())
    }

    pub(crate) fn set_aix_control(
        &self,
        state: crate::aix_control_sidecar::AixControlSidecarState,
    ) {
        if let Ok(mut guard) = self.aix_control.lock() {
            *guard = Some(state);
        }
    }

    fn aix_control(&self) -> Option<crate::aix_control_sidecar::AixControlSidecarState> {
        self.aix_control.lock().ok().and_then(|g| g.clone())
    }

    /// Returns `(session_id, peer_id, peer_label, host_device_id)` for an active `device.connect` binding.
    pub(crate) fn active_peer_metadata(&self, session_id: &str) -> Option<(String, String, String)> {
        let inner = self.inner.lock().ok()?;
        let active = inner.active.get(session_id)?;
        let peer_id = active
            .requester
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("session:{session_id}"));
        let peer_label = active
            .requester
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("Session {}", &session_id[..session_id.len().min(8)]));
        let host_id = inner.signal_device_id.clone().unwrap_or_default();
        Some((peer_id, peer_label, host_id))
    }

    fn embedded_sshd(&self) -> Arc<crate::embedded_sshd::EmbeddedSshServer> {
        self.embedded_sshd
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_else(|_| Arc::new(crate::embedded_sshd::EmbeddedSshServer::default()))
    }

    fn revoke_matching(&self, inner: &mut Inner, predicate: impl Fn(&ActiveOffer) -> bool) {
        let ids: Vec<_> = inner
            .active
            .iter()
            .filter(|(_, active)| predicate(active))
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            if let Some(active) = inner.active.remove(&id) {
                self.revoke_active(active);
            }
        }
    }
    pub(crate) fn set_connection_methods(
        &self,
        methods: crate::connection_auth::ConnectionMethods,
    ) -> Result<(), DirectOfferError> {
        let mut inner = self.inner.lock().map_err(|_| DirectOfferError::State)?;
        inner.connection_methods = methods;
        let rejected = inner
            .pending
            .iter()
            .filter(|(_, (offer, _))| {
                !methods.allows_offer(&offer.capability, offer.credential_kind.as_deref())
            })
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        for id in rejected {
            inner.pending.remove(&id);
            if let Some(tx) = &inner.signal_tx {
                let _ = tx.try_send(consent_message(
                    "direct_offer_reject",
                    &id,
                    inner.install_proof.as_deref(),
                ));
            }
        }
        self.revoke_matching(&mut inner, |offer| {
            !methods.allows_offer(&offer.capability, offer.credential_kind.as_deref())
        });
        Ok(())
    }
    pub(crate) fn set_desktop_consent(&self, enabled: bool) -> Result<(), DirectOfferError> {
        let mut inner = self.inner.lock().map_err(|_| DirectOfferError::State)?;
        inner.desktop_consent = enabled;
        if !enabled {
            inner.pending.retain(|_, (offer, _)| {
                offer.capability != "desktop.control" && offer.capability != "screen.share"
            });
        }
        if !enabled {
            self.revoke_matching(&mut inner, |offer| {
                matches!(
                    offer.capability.as_str(),
                    "desktop.control" | "screen.share"
                )
            });
        }
        Ok(())
    }
    pub(crate) fn set_clipboard_consent(&self, enabled: bool) -> Result<(), DirectOfferError> {
        let mut inner = self.inner.lock().map_err(|_| DirectOfferError::State)?;
        inner.clipboard_consent = enabled;
        if !enabled {
            inner.pending.retain(|_, (offer, _)| {
                offer.capability != "clipboard.read" && offer.capability != "clipboard.write"
            });
            self.revoke_matching(&mut inner, |offer| {
                matches!(
                    offer.capability.as_str(),
                    "clipboard.read" | "clipboard.write"
                )
            });
        }
        Ok(())
    }
    pub(crate) fn set_unattended_access_enabled(
        &self,
        enabled: bool,
    ) -> Result<(), DirectOfferError> {
        let mut inner = self.inner.lock().map_err(|_| DirectOfferError::State)?;
        inner.unattended_access_enabled = enabled;
        if !enabled {
            self.revoke_matching(&mut inner, |_| true);
        }
        Ok(())
    }
    pub(crate) fn set_ssh_resident_policy(
        &self,
        policy: Option<crate::domain::ResidentSshPolicy>,
    ) -> Result<(), DirectOfferError> {
        let mut inner = self.inner.lock().map_err(|_| DirectOfferError::State)?;
        if policy.is_none() || inner.resident_policy != policy {
            inner.resident_policy = policy;
            self.revoke_matching(&mut inner, |offer| {
                offer.resident_tool == Some(ResidentTool::Ssh)
            });
        }
        Ok(())
    }
    /// Sets or clears background port-forward resident admission, revoking only
    /// active sessions admitted via resident port-forward policy when disabled/changed.
    pub(crate) fn set_forward_resident_policy(
        &self,
        policy: Option<crate::domain::ResidentSshPolicy>,
    ) -> Result<(), DirectOfferError> {
        let mut inner = self.inner.lock().map_err(|_| DirectOfferError::State)?;
        if policy.is_none() || inner.resident_forward_policy != policy {
            inner.resident_forward_policy = policy;
            self.revoke_matching(&mut inner, |offer| {
                offer.resident_tool == Some(ResidentTool::Forward)
            });
        }
        Ok(())
    }
    /// Sets or clears background USB-mapping resident admission, revoking only
    /// active sessions admitted via resident USB policy when disabled/changed.
    pub(crate) fn set_usb_resident_policy(
        &self,
        policy: Option<crate::domain::ResidentSshPolicy>,
    ) -> Result<(), DirectOfferError> {
        let mut inner = self.inner.lock().map_err(|_| DirectOfferError::State)?;
        if policy.is_none() || inner.resident_usb_policy != policy {
            inner.resident_usb_policy = policy;
            self.revoke_matching(&mut inner, |offer| {
                offer.resident_tool == Some(ResidentTool::Usb)
            });
        }
        Ok(())
    }
    pub(crate) fn voice_manager(&self) -> Arc<crate::remote_voice::VoiceManager> {
        self.voice.clone()
    }
    pub(crate) fn incoming_mirror(&self) -> Option<crate::remote_mirror::IncomingMirror> {
        self.mirror.incoming_state()
    }
    pub(crate) fn stop_incoming_mirror(&self, id: &str) {
        self.mirror.stop_incoming(id);
    }
    pub(crate) fn cleanup_file_tasks(&self) {
        self.files.cleanup_expired();
        self.audio.cleanup_expired();
        self.voice.cleanup_expired();
        self.collaboration.cleanup_expired();
        self.camera.cleanup_expired();
        self.mirror.cleanup_expired();
    }

    pub(crate) fn usb_policy(&self) -> Result<crate::remote_usb::UsbPolicy, String> {
        self.usb_policy
            .lock()
            .map(|policy| policy.clone())
            .map_err(|_| "USB policy unavailable".into())
    }
    pub(crate) fn usb_policy_ready(&self) -> bool {
        self.usb_policy
            .lock()
            .ok()
            .is_some_and(|policy| policy.enabled && !policy.allowed_busids.is_empty())
    }
    pub(crate) fn apply_usb_policy_for_session(
        &self,
        session_id: &str,
        policy: crate::remote_usb::UsbPolicy,
    ) -> Result<(), String> {
        self.apply_usb_policy_for_session_checked(
            session_id,
            policy,
            crate::remote_usb::sharing_supported(),
        )
    }
    /// 在不撤销指定 `session_id` 会话的前提下原子更新本机 USB 共享策略；
    /// 若关闭共享或移除了先前已放行的 busid，会主动关闭对应绑定上的活跃 USB 传输连接以促使立即卸载。
    fn apply_usb_policy_for_session_checked(
        &self,
        session_id: &str,
        policy: crate::remote_usb::UsbPolicy,
        sharing_supported: bool,
    ) -> Result<(), String> {
        policy.validate()?;
        if policy.enabled && !sharing_supported {
            return Err("USB sharing is unavailable on this platform".into());
        }
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "Direct offer state unavailable")?;
        let target_binding = inner
            .active
            .get(session_id)
            .filter(|active| active.expires_at > Utc::now())
            .map(|active| active.binding.clone());
        let previous = {
            let mut guard = self
                .usb_policy
                .lock()
                .map_err(|_| "USB policy unavailable")?;
            let prev = guard.clone();
            *guard = policy.clone();
            prev
        };
        // 撤销除当前调整会话之外的其他 USB 授权会话，保持策略收敛边界与 configure_usb 一致。
        self.revoke_matching(&mut inner, |active| {
            active.session_id != session_id
                && (active.capability == "usb.control" || active.permissions.is_some_and(|p| p.usb))
        });
        let tightened = !policy.enabled
            || previous
                .allowed_busids
                .iter()
                .any(|busid| !policy.allowed_busids.contains(busid));
        if tightened {
            if let Some(binding) = target_binding {
                if let Ok(connections) = self.connections.lock() {
                    if let Some(peers) = connections.get(&binding) {
                        for peer in peers {
                            peer.close();
                        }
                    }
                }
            }
        }
        Ok(())
    }
    pub(crate) fn configure_usb(&self, policy: crate::remote_usb::UsbPolicy) -> Result<(), String> {
        policy.validate()?;
        if policy.enabled && !crate::remote_usb::sharing_supported() {
            return Err("USB sharing is unavailable on this platform".into());
        }
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "Direct offer state unavailable")?;
        self.revoke_matching(&mut inner, |active| {
            active.capability == "usb.control" || active.permissions.is_some_and(|p| p.usb)
        });
        *self
            .usb_policy
            .lock()
            .map_err(|_| "USB policy unavailable")? = policy;
        Ok(())
    }
    fn usb_authorization(
        &self,
        binding: &GrantBinding,
    ) -> Option<(crate::remote_usb::UsbPolicy, u64)> {
        let inner = self.inner.lock().ok()?;
        let active = inner.binding_active(binding)?;
        if !(active.capability == "usb.control"
            || active.capability == "device.connect" && active.permissions.is_some_and(|p| p.usb))
            || active.expires_at <= Utc::now()
        {
            return None;
        }
        let policy = self.usb_policy.lock().ok()?.clone();
        if !policy.enabled {
            return None;
        }
        Some((policy, active.expires_at.timestamp().max(0) as u64))
    }
    pub fn registry(&self) -> Arc<GrantRegistry> {
        self.registry.clone()
    }

    pub(crate) fn host_control(&self) -> &Arc<crate::remote_host_control::HostControlManager> {
        &self.host_control
    }

    pub(crate) fn active_capability(&self, binding: &GrantBinding) -> Option<String> {
        let inner = self.inner.lock().ok()?;
        let active = inner.binding_active(binding)?;
        (active.binding == *binding && active.expires_at > Utc::now())
            .then(|| active.capability.clone())
    }

    /// Returns the `@username` restriction attached to an active `mdns_ssh_token` session, if any.
    pub(crate) fn allowed_ssh_username(&self, binding: &GrantBinding) -> Option<String> {
        let inner = self.inner.lock().ok()?;
        let active = inner.binding_active(binding)?;
        active.allowed_ssh_username.clone()
    }

    /// 返回当前绑定对应的会话 ID 与请求方身份，供 USB 锁盘等需人工确认的提示关联会话。
    fn session_identity(&self, binding: &GrantBinding) -> Option<(String, Option<String>)> {
        self.inner.lock().ok().and_then(|inner| {
            inner
                .binding_active(binding)
                .map(|active| (active.session_id.clone(), active.requester.clone()))
        })
    }

    /// 记录当前绑定对应的被控端敏感操作提醒；仅当绑定处于有效状态时才会写入本地活动日志，并交由悬浮窗弹出跳动提醒。
    fn notify_sensitive_operation(
        &self,
        binding: &GrantBinding,
        kind: &str,
        severity: &str,
        target: Option<&str>,
        throttle_secs: u64,
    ) {
        let meta = self.inner.lock().ok().and_then(|inner| {
            inner
                .binding_active(binding)
                .map(|active| (active.session_id.clone(), active.requester.clone()))
        });
        if let Some((session_id, requester)) = meta {
            crate::connection_activity::record_sensitive_operation(
                &session_id,
                requester.as_deref(),
                kind,
                severity,
                target,
                Duration::from_secs(throttle_secs),
            );
        }
    }

    /// Revokes all active sessions associated with a verified `peer_id` (requester or `session:<id>`).
    pub(crate) fn revoke_sessions_for_peer(&self, peer_id: &str) {
        if let Ok(mut inner) = self.inner.lock() {
            self.revoke_matching(&mut inner, |active| {
                let candidate_id = active
                    .requester
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("session:{}", active.session_id));
                candidate_id == peer_id || active.session_id == peer_id
            });
        }
    }

    fn revoke_active(&self, active: ActiveOffer) {
        for token in &active.media_authorizations {
            token.store(false, Ordering::Release);
        }
        active.forward_allowed.store(false, Ordering::Release);
        active.ai_allowed.store(false, Ordering::Release);
        if let Some(ai) = self.ai_share() {
            ai.revoke_peer_session(&active.session_id);
        }
        // 会话撤销或断开时立即清除该会话遗留的敏感操作弹窗，避免悬浮提示残留。
        crate::connection_activity::deactivate_session_alerts(&active.session_id);
        self.terminals.cancel_binding(&active.binding);
        self.files.cancel_binding(&active.binding);
        self.audio.cancel_binding(&active.binding);
        self.voice.cancel_binding(&active.binding);
        self.collaboration.cancel_binding(&active.binding);
        crate::stop_local_voice_binding(&active.binding);
        self.camera.cancel_binding(&active.binding);
        self.mirror.cancel_binding(&active.binding);
        // 会话撤销或断开时自动解除物理键鼠屏蔽、关闭防录屏隐私遮罩、清理虚拟屏、恢复原静音状态并按需锁屏。
        self.host_control.cancel_binding(&active.binding, true);
        self.desktop_gate.revoke_bound_input(&active.binding);
        self.registry.revoke(&active.binding);
        if let Ok(manager) = self.ssh_manager.lock() {
            if let Some(manager) = manager.as_ref() {
                manager.cancel_binding(&active.binding);
            }
        }
        if let Ok(mut connections) = self.connections.lock() {
            for connection in connections.remove(&active.binding).into_iter().flatten() {
                connection.close();
            }
        }
    }

    fn track_connection(&self, binding: &GrantBinding, connection: CtunConnection) -> bool {
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        let Some(active) = (if inner.current_account_epoch() {
            inner
                .active
                .values_mut()
                .find(|a| a.binding == *binding && a.expires_at > Utc::now())
        } else {
            None
        }) else {
            return false;
        };
        let Ok(mut connections) = self.connections.lock() else {
            return false;
        };
        // One reader and one tool owner per binding. The prior connection's
        // cleanup must finish before a reconnect can own the same resources.
        if connections.contains_key(binding) {
            return false;
        }
        active.ever_connected = true;
        if active.capability == "desktop.control"
            || active.permissions.is_some_and(|p| p.mouse || p.keyboard)
        {
            self.desktop_gate.allow_bound_input(binding.clone());
        }
        connections
            .entry(binding.clone())
            .or_default()
            .push(connection);
        true
    }

    /// Accept one incoming pinned direct CTUN connection using the exact offer
    /// registry. Endpoint certificate provisioning/advertisement remains an
    /// explicit enrollment concern; this helper never creates a fallback
    /// identity or accepts a connection after stop/expiry/revocation.
    pub async fn accept_direct(
        &self,
        endpoint: &CtunEndpoint,
    ) -> Result<CtunConnection, CtunError> {
        endpoint.accept(self.registry()).await
    }
    pub fn status(&self) -> Result<DirectOfferStatus, DirectOfferError> {
        self.expire_now()?;
        let mut inner = self.inner.lock().map_err(|_| DirectOfferError::State)?;
        if inner.running
            && inner
                .last_signal_at
                .is_none_or(|last| last.elapsed() > Duration::from_secs(30))
        {
            inner.signal_ready = false;
            self.revoke_matching(&mut inner, |_| true);
        }
        let connections = self
            .connections
            .lock()
            .map_err(|_| DirectOfferError::State)?;
        let is_live = |active: &ActiveOffer| -> bool {
            !active.ever_connected
                || connections
                    .get(&active.binding)
                    .is_some_and(|list| list.iter().any(|conn| !conn.is_closed()))
        };
        let mut active_connections: Vec<_> = inner
            .active
            .values()
            .filter(|active| is_live(active))
            .map(|active| ActiveConnectionStatus {
                session_id: active.session_id.clone(),
                requester: active.requester.clone(),
                capability: active.capability.clone(),
                requested_tool: active.requested_tool.clone(),
                expires_at: active.expires_at,
                connection_permissions: active.permissions,
            })
            .collect();
        active_connections.sort_by(|a, b| a.session_id.cmp(&b.session_id));
        let latest = inner
            .active
            .values()
            .filter(|active| is_live(active))
            .max_by_key(|a| a.generation);
        Ok(DirectOfferStatus {
            active_connections,
            connection_permissions: latest.and_then(|offer| offer.permissions),
            pending_requester: inner
                .pending
                .values()
                .next()
                .and_then(|(offer, _)| offer.pending_requester()),
            active_requester: latest.and_then(|offer| offer.requester.clone()),
            running: inner.running,
            ready: inner.signal_ready,
            active_direct_session: latest.map(|a| a.session_id.clone()),
            pending_direct_session: inner
                .pending
                .values()
                .next()
                .map(|(offer, _)| offer.direct_session_id.clone()),
            pending_capability: inner
                .pending
                .values()
                .next()
                .map(|(offer, _)| offer.capability.clone()),
            pending_one_time_invitation: inner.pending.values().next().is_some_and(|(offer, _)| {
                offer.credential_kind.as_deref() == Some("invitation")
                    && offer.manual_requester_account_id.is_some()
            }),
            pending_remember_device_id: inner.pending.values().next()
                .and_then(|(offer, _)| offer.remember_device().map(str::to_owned)),
            pending_remember_device_name: inner.pending.values().next()
                .and_then(|(offer, _)| offer.remember_device().and(offer.remember_device_name.clone())),
            pending_requested_tool: inner.pending.values().next().and_then(|(offer, _)| {
                offer
                    .requested_tool
                    .as_deref()
                    .and_then(supported_requested_tool)
                    .map(str::to_owned)
            }),
            pending_expires_at: inner
                .pending
                .values()
                .next()
                .map(|(offer, _)| offer.accept_deadline()),
            capability: latest.map(|a| a.capability.clone()),
            expires_at: latest.map(|a| a.expires_at),
            transport: "WSS signaling; direct QUIC with optional STUN/opaque relay",
            desktop_consent: inner.desktop_consent,
            clipboard_consent: inner.clipboard_consent,
            unattended_access_enabled: inner.unattended_access_enabled,
        })
    }
    pub fn require_ready(&self) -> Result<(), DirectOfferError> {
        let status = self.status()?;
        if status.running && status.ready {
            Ok(())
        } else {
            Err(DirectOfferError::NotReady)
        }
    }

    /// 返回当前已通过服务端认证的信令连接代际号；未就绪或已断开时返回 `None`。
    /// 由于控制面在 WSS 断开时会立即删除 `device_endpoint_advertisements`，维护协程通过比对
    /// 该代际号检测断线重连并立即重新发布端点，避免退化成长达数分钟的 `device_not_ready` 窗口。
    pub fn ready_signal_generation(&self) -> Option<u64> {
        self.inner.lock().ok().and_then(|inner| {
            (inner.running && inner.signal_ready).then_some(inner.signal_generation)
        })
    }

    /// 返回信令状态变更通知器，供维护协程在读取状态前预先注册 `notified().enable()`，
    /// 彻底消除读取代际号与进入等待之间可能丢失唤醒信号的竞态。
    pub fn signal_state_notifier(&self) -> Arc<Notify> {
        self.signal_state_changed.clone()
    }

    /// 等待下一次 WSS 信令就绪或断线状态变更。
    pub async fn wait_signal_state_change(&self) {
        self.signal_state_changed.notified().await;
    }
    pub fn stop(&self) -> Result<(), DirectOfferError> {
        let mut inner = self.inner.lock().map_err(|_| DirectOfferError::State)?;
        if let Some(stop) = inner.stop.take() {
            let _ = stop.send(true);
        }
        if let Ok(mut ws_stop) = self.webssh_stop.lock() {
            if let Some(stop) = ws_stop.take() {
                let _ = stop.send(true);
            }
        }
        inner.running = false;
        inner.signal_ready = false;
        inner.last_signal_at = None;
        inner.pending.clear();
        inner.signal_tx = None;
        inner.install_proof = None;
        inner.signal_url = None;
        inner.signal_device_id = None;
        self.revoke_matching(&mut inner, |_| true);
        self.terminals.cancel_all();
        self.files.cancel_all();
        self.audio.cancel_all();
        self.voice.cancel_all();
        self.collaboration.cancel_all();
        crate::stop_all_local_voice();
        self.camera.cancel_all();
        self.mirror.cancel_all();
        Ok(())
    }

    /// Revokes the active direct grant without stopping authenticated signaling.
    /// Local endpoint shutdown uses this to close active bindings while leaving
    /// the receiver ready for the next endpoint start.
    pub fn revoke_current_binding(&self) -> Result<(), DirectOfferError> {
        let mut inner = self.inner.lock().map_err(|_| DirectOfferError::State)?;
        self.revoke_matching(&mut inner, |_| true);
        Ok(())
    }

    /// Ends only the chosen session; other approved peers retain their grants.
    pub fn revoke_connection(&self, session_id: &str) -> Result<(), DirectOfferError> {
        let mut inner = self.inner.lock().map_err(|_| DirectOfferError::State)?;
        let active = inner
            .active
            .remove(session_id)
            .ok_or(DirectOfferError::InvalidOffer)?;
        self.revoke_active(active);
        Ok(())
    }

    /// A durable access-grant revocation is a fail-closed local boundary even
    /// before an authenticated signaling revoke reaches this endpoint.
    pub(crate) fn revoke_access_grant(&self, access_grant_id: &str) {
        if let Ok(mut inner) = self.inner.lock() {
            self.revoke_matching(&mut inner, |active| {
                active.binding.access_grant_id == access_grant_id
            });
        }
    }
    /// Losing the authenticated signaling channel is a fail-closed boundary:
    /// a direct CTUN offer is not valid without fresh control-plane liveness.
    fn signal_connection_ended(&self, signal_generation: u64) {
        let ended = if let Ok(mut inner) = self.inner.lock() {
            // A previously stopped WSS task must not clear the state installed
            // by a replacement connection.
            if !inner.running || inner.signal_generation != signal_generation {
                false
            } else {
                inner.running = false;
                inner.stop = None;
                inner.signal_tx = None;
                inner.install_proof = None;
                inner.signal_url = None;
                inner.signal_device_id = None;
                inner.pending.clear();
                inner.signal_ready = false;
                inner.last_signal_at = None;
                if let Ok(mut ws_stop) = self.webssh_stop.lock() {
                    if let Some(stop) = ws_stop.take() {
                        let _ = stop.send(true);
                    }
                }
                self.revoke_matching(&mut inner, |_| true);
                true
            }
        } else {
            false
        };
        if ended {
            // 释放锁后再唤醒维护协程，使其立即触发重连而不是被动等待 15 秒轮询。
            self.signal_state_changed.notify_waiters();
        }
    }
    fn revoke_if_signal_stale(&self, signal_generation: u64, since_start: Duration) -> bool {
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        if !inner.running || inner.signal_generation != signal_generation {
            return false;
        }
        if inner
            .account_epoch
            .as_ref()
            .is_some_and(|e| !e.load(Ordering::Acquire))
        {
            if let Some(stop) = &inner.stop {
                let _ = stop.send(true);
            }
            if let Ok(mut ws_stop) = self.webssh_stop.lock() {
                if let Some(stop) = ws_stop.take() {
                    let _ = stop.send(true);
                }
            }
            inner.signal_ready = false;
            inner.pending.clear();
            self.revoke_matching(&mut inner, |_| true);
            return false;
        }
        let stale = match inner.last_signal_at {
            Some(last) => last.elapsed() > Duration::from_secs(30),
            None => since_start >= SIGNAL_START_TIMEOUT,
        };
        if stale {
            inner.signal_ready = false;
            inner.pending.clear();
            self.revoke_matching(&mut inner, |_| true);
            // The TCP/TLS timeout does not cover a server that accepts the
            // upgrade but never acknowledges authentication.
            if let Some(stop) = &inner.stop {
                let _ = stop.send(true);
            }
            let phase = if inner.last_signal_at.is_none() {
                "auth"
            } else {
                "heartbeat"
            };
            drop(inner);
            crate::desktop_control::append_desktop_stream_diag(&format!(
                "signal_timeout phase={phase} generation={signal_generation}"
            ));
            return false;
        }
        true
    }
    pub fn start(&self, credentials: DeviceWssCredentials) -> Result<(), DirectOfferError> {
        if credentials.url.is_empty()
            || credentials.device_id.is_empty()
            || credentials.install_proof.len() < 32
        {
            return Err(DirectOfferError::CredentialsUnavailable);
        }
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let (signal_tx, mut outbound_rx) = mpsc::channel::<String>(SIGNAL_QUEUE_CAPACITY);
        let signal_generation = {
            let mut inner = self.inner.lock().map_err(|_| DirectOfferError::State)?;
            if inner.running {
                return Err(DirectOfferError::AlreadyRunning);
            }
            inner.signal_identity = credentials.identity.clone();
            inner.account_epoch = Some(credentials.account_epoch.clone());
            inner.running = true;
            inner.stop = Some(stop_tx);
            inner.signal_tx = Some(signal_tx);
            inner.install_proof = Some(credentials.install_proof.clone());
            inner.signal_url = Some(credentials.url.clone());
            inner.signal_device_id = Some(credentials.device_id.clone());
            if let Ok(mut ws_stop) = self.webssh_stop.lock() {
                if let Some(old_stop) = ws_stop.take() {
                    let _ = old_stop.send(true);
                }
                let (new_stop, _) = watch::channel(false);
                *ws_stop = Some(new_stop);
            }
            inner.signal_generation += 1;
            // A socket connection alone is insufficient. The endpoint becomes
            // ready only after a server-originated authenticated acknowledgement
            // or keepalive proves the authenticated signal path is live.
            inner.signal_ready = false;
            inner.last_signal_at = None;
            inner.signal_generation
        };
        let watchdog = self.clone();
        tokio::spawn(async move {
            let started = Instant::now();
            while watchdog.revoke_if_signal_stale(signal_generation, started.elapsed()) {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        let agent = self.clone();
        tokio::spawn(async move {
            struct SignalGuard(DirectOfferAgent, u64);
            impl Drop for SignalGuard {
                fn drop(&mut self) {
                    self.0.signal_connection_ended(self.1);
                }
            }
            // Also reset readiness when a task is canceled or unwinds.
            let _guard = SignalGuard(agent.clone(), signal_generation);
            let result = async {
                let (socket, _) = tokio::select! {
                    biased;
                    _ = stop_rx.changed() => return Err(()),
                    result = tokio::time::timeout(Duration::from_secs(10), connect_native_rendezvous(&credentials.url)) => result.map_err(|_| ())?.map_err(|_| ())?,
                };
                let (mut sink, mut stream) = socket.split();
                let auth = serde_json::json!({
                    "type": "authenticate_device",
                    "device_id": credentials.device_id,
                    "install_proof": credentials.install_proof,
                    "agent_direct_offer_version": 1,
                    "supports_finite_session_expiry": true,
                });
                send_signal(&mut sink, Message::Text(auth.to_string()), &mut stop_rx).await?;
                loop {
                    tokio::select! {
                        changed = stop_rx.changed() => { let _ = changed; break; }
                        outbound = outbound_rx.recv() => {
                            let Some(message) = outbound else { break; };
                            if send_signal(&mut sink, Message::Text(message), &mut stop_rx).await.is_err() {
                                break;
                            }
                        }
                        item = stream.next() => match item {
                            Some(Ok(Message::Text(text))) => {
                                if let Some(acknowledgement) = agent.handle_signal_json(signal_generation, &text) {
                                    if send_signal(&mut sink, Message::Text(acknowledgement), &mut stop_rx).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                            _ => {}
                        }
                    }
                }
                Ok::<(), ()>(())
            }.await;
            let _ = result;
            agent.signal_connection_ended(signal_generation);
        });
        Ok(())
    }
    fn handle_signal_json(&self, signal_generation: u64, text: &str) -> Option<String> {
        // An old WSS task may still yield buffered frames after a replacement
        // is started. Its generation is rechecked while the offer/revocation
        // mutation lock is held, rather than merely before parsing the frame.
        let kind = serde_json::from_str::<serde_json::Value>(text)
            .ok()
            .and_then(|v| {
                v.get("type")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            });
        match kind.as_deref() {
            Some("authenticated") | Some("signal_keepalive") => {
                self.refresh_signal_readiness(signal_generation);
            }
            Some("direct_offer") => {
                if let Ok(offer) = parse_offer(text) {
                    let session_id = offer.direct_session_id.clone();
                    if !self.inner.lock().ok().is_some_and(|inner| {
                        inner
                            .connection_methods
                            .allows_offer(&offer.capability, offer.credential_kind.as_deref())
                    }) {
                        let proof = self
                            .inner
                            .lock()
                            .ok()
                            .and_then(|inner| inner.install_proof.clone());
                        return Some(consent_message(
                            "direct_offer_reject",
                            &session_id,
                            proof.as_deref(),
                        ));
                    }
                    if offer.requires_local_confirmation {
                        let usb_policy_ready = self.usb_policy_ready();
                        let auto_decision = self.inner.lock().ok().and_then(|inner| {
                            if !inner.running
                                || !inner.signal_ready
                                || inner.signal_generation != signal_generation
                                || !inner.connection_methods.allows_offer(
                                    &offer.capability,
                                    offer.credential_kind.as_deref(),
                                )
                            {
                                return None;
                            }
                            auto_permissions_with_usb_policy(
                                &offer,
                                inner.resident_allowances(&offer),
                                crate::remote_usb::sharing_supported(),
                                usb_policy_ready,
                            )
                        });
                        if let Some(auto_permissions) = auto_decision {
                            crate::android_diag_log(&format!(
                                "offer received: capability={} same_account={} requested_tool={:?} auto_accepted=true",
                                offer.capability, offer.same_account, offer.requested_tool
                            ));
                            let proof = self
                                .inner
                                .lock()
                                .ok()
                                .and_then(|inner| inner.install_proof.clone());
                            let installed = self.install_offer(
                                offer,
                                Some(signal_generation),
                                auto_permissions,
                                true,
                            );
                            if installed.is_ok()
                                && self
                                    .active_direct_session_matches(signal_generation, &session_id)
                            {
                                return Some(consent_message(
                                    "direct_offer_ack",
                                    &session_id,
                                    proof.as_deref(),
                                ));
                            }
                            return Some(consent_message(
                                "direct_offer_reject",
                                &session_id,
                                proof.as_deref(),
                            ));
                        }
                        crate::android_diag_log(&format!(
                            "offer received: capability={} same_account={} requested_tool={:?} auto_accepted=false",
                            offer.capability, offer.same_account, offer.requested_tool
                        ));
                        let queued = self
                            .inner
                            .lock()
                            .ok()
                            .filter(|inner| {
                                inner.running
                                    && inner.signal_ready
                                    && inner.signal_generation == signal_generation
                                    && inner.current_account_epoch()
                                    && inner.connection_methods.allows_offer(
                                        &offer.capability,
                                        offer.credential_kind.as_deref(),
                                    )
                            })
                            .map(|mut inner| {
                                inner
                                    .pending
                                    .insert(session_id.clone(), (offer, signal_generation));
                            })
                            .is_some();
                        if !queued {
                            let proof = self
                                .inner
                                .lock()
                                .ok()
                                .and_then(|inner| inner.install_proof.clone());
                            return Some(consent_message(
                                "direct_offer_reject",
                                &session_id,
                                proof.as_deref(),
                            ));
                        }
                        return None;
                    }
                    let unattended_enabled = self
                        .inner
                        .lock()
                        .ok()
                        .is_some_and(|inner| inner.unattended_access_enabled);
                    if !unattended_enabled {
                        let proof = self
                            .inner
                            .lock()
                            .ok()
                            .and_then(|inner| inner.install_proof.clone());
                        return Some(consent_message(
                            "direct_offer_reject",
                            &session_id,
                            proof.as_deref(),
                        ));
                    }
                    let proof = self
                        .inner
                        .lock()
                        .ok()
                        .and_then(|inner| inner.install_proof.clone());
                    if self.install_bound(offer, Some(signal_generation)).is_ok()
                        && self.active_direct_session_matches(signal_generation, &session_id)
                    {
                        return Some(consent_message(
                            "direct_offer_ack",
                            &session_id,
                            proof.as_deref(),
                        ));
                    }
                    return Some(consent_message(
                        "direct_offer_reject",
                        &session_id,
                        proof.as_deref(),
                    ));
                }
            }
            Some("primary_invitation_approved") => {
                // Only the authenticated signal channel can resolve the original
                // invitation. Take permissions from its scope, never the reply.
                let frame: serde_json::Value = serde_json::from_str(text).ok()?;
                let id = frame.get("direct_session_id")?.as_str()?;
                let usb_ready = self.usb_policy_ready();
                let (offer, proof) = {
                    let mut inner = self.inner.lock().ok()?;
                    let (pending, generation) = inner.pending.get(id)?;
                    if *generation != signal_generation
                        || inner.signal_generation != signal_generation
                        || !pending.primary_can_approve
                        || pending.credential_kind.as_deref() != Some("invitation")
                        || pending.capability != "device.connect"
                        || !pending.requires_local_confirmation
                        || (is_usb_offer(pending) && crate::remote_usb::sharing_supported() && !usb_ready)
                    {
                        return None;
                    }
                    (inner.pending.remove(id)?.0, inner.install_proof.clone())
                };
                let installed = permissions_for_requested_tool(offer.requested_tool.as_deref())
                    .is_some_and(|permissions| {
                        self.install_bound_with_permissions(offer, Some(signal_generation), Some(permissions)).is_ok()
                            && self.active_direct_session_matches(signal_generation, id)
                    });
                return Some(consent_message(
                    if installed { "direct_offer_ack" } else { "direct_offer_reject" },
                    id,
                    proof.as_deref(),
                ));
            }
            Some("direct_revoke") => {
                if let Ok(revoke) = parse_revoke(text) {
                    let _ = self.revoke_bound(revoke, Some(signal_generation));
                }
            }
            Some("webssh_offer") => {
                if let Ok(offer) = crate::webssh_agent::WebSshOffer::parse_and_validate(text) {
                    let credentials = self.inner.lock().ok().and_then(|inner| {
                        if !inner.running
                            || !inner.signal_ready
                            || !inner.current_account_epoch()
                            || inner.signal_generation != signal_generation
                        {
                            return None;
                        }
                        Some((
                            inner.signal_url.clone()?,
                            inner.signal_device_id.clone()?,
                            inner.install_proof.clone()?,
                        ))
                    });
                    let stop_rx = self
                        .webssh_stop
                        .lock()
                        .ok()
                        .and_then(|guard| guard.as_ref().map(|tx| tx.subscribe()));
                    if let (Some((ws_url, device_id, install_proof)), Some(stop_rx)) =
                        (credentials, stop_rx)
                    {
                        if let Ok(permit) = self.webssh_permits.0.clone().try_acquire_owned() {
                            let (token_cancel_rx, cancel_guard) =
                                self.mdns_ssh_cancels.register(&offer.token_id);
                            tauri::async_runtime::spawn(async move {
                                let _permit = permit;
                                let _cancel_guard = cancel_guard;
                                crate::webssh_agent::run_webssh_session(
                                    ws_url,
                                    device_id,
                                    install_proof,
                                    offer,
                                    stop_rx,
                                    token_cancel_rx,
                                )
                                .await;
                            });
                        }
                    }
                }
            }
            Some("ssh_gateway_offer") => {
                // 处理公网 TCP SSH 网关下发的反向会话配对请求，复用与 WebSSH 相同的凭证校验与并发配额。
                if let Ok(offer) = crate::webssh_agent::SshGatewayOffer::parse_and_validate(text) {
                    let credentials = self.inner.lock().ok().and_then(|inner| {
                        if !inner.running
                            || !inner.signal_ready
                            || !inner.current_account_epoch()
                            || inner.signal_generation != signal_generation
                        {
                            return None;
                        }
                        Some((
                            inner.signal_url.clone()?,
                            inner.signal_device_id.clone()?,
                            inner.install_proof.clone()?,
                        ))
                    });
                    let stop_rx = self
                        .webssh_stop
                        .lock()
                        .ok()
                        .and_then(|guard| guard.as_ref().map(|tx| tx.subscribe()));
                    if let (Some((ws_url, device_id, install_proof)), Some(stop_rx)) =
                        (credentials, stop_rx)
                    {
                        if let Ok(permit) = self.webssh_permits.0.clone().try_acquire_owned() {
                            let embedded_sshd = self.embedded_sshd();
                            let (token_cancel_rx, cancel_guard) =
                                self.mdns_ssh_cancels.register(&offer.token_id);
                            tauri::async_runtime::spawn(async move {
                                let _permit = permit;
                                let _cancel_guard = cancel_guard;
                                crate::webssh_agent::run_ssh_gateway_session(
                                    ws_url,
                                    device_id,
                                    install_proof,
                                    offer,
                                    embedded_sshd,
                                    stop_rx,
                                    token_cancel_rx,
                                )
                                .await;
                            });
                        }
                    }
                }
            }
            Some("mdns_ssh_revoke") => {
                if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(text) {
                    if let Some(token_id) = parsed.get("token_id").and_then(|v| v.as_str()) {
                        self.mdns_ssh_cancels.revoke_token(token_id);
                    }
                }
            }
            Some("mdns_ssh_revoke_all") => {
                self.mdns_ssh_cancels.revoke_all();
            }
            _ => {}
        }
        None
    }

    fn active_direct_session_matches(&self, signal_generation: u64, session_id: &str) -> bool {
        self.inner.lock().ok().is_some_and(|inner| {
            inner.running
                && inner.signal_ready
                && inner.current_account_epoch()
                && inner.signal_generation == signal_generation
                && inner
                    .active
                    .get(session_id)
                    .is_some_and(|active| active.expires_at > Utc::now())
        })
    }
    fn refresh_signal_readiness(&self, signal_generation: u64) {
        let became_ready = if let Ok(mut inner) = self.inner.lock() {
            if inner.running && inner.signal_generation == signal_generation {
                let first_ready = !inner.signal_ready;
                inner.signal_ready = true;
                inner.last_signal_at = Some(Instant::now());
                first_ready
            } else {
                false
            }
        } else {
            false
        };
        if became_ready {
            // 仅在由未就绪转为就绪时广播一次，避免每次 signal_keepalive 心跳都唤醒维护循环。
            self.signal_state_changed.notify_waiters();
        }
    }

    /// Activates one pending offer only after a local native confirmation.
    /// The browser cannot call this with an offer payload; it can provide only
    /// the opaque session id shown by the local endpoint status.
    pub fn decide_device_connection(
        &self,
        session_id: &str,
        permissions: ConnectionPermissions,
        remember: bool,
    ) -> Result<(), DirectOfferError> {
        let (offer, generation, tx, proof) = {
            let mut inner = self.inner.lock().map_err(|_| DirectOfferError::State)?;
            if !inner.running || !inner.signal_ready {
                return Err(DirectOfferError::NotReady);
            }
            if remember {
                let (offer, _) = inner.pending.get(session_id).ok_or(DirectOfferError::InvalidOffer)?;
                // A saved decision grants exactly the preset used on reconnect.
                // Custom selections must never silently regain unchecked permissions.
                if offer.remember_device().is_none()
                    || inner.install_proof.as_deref().is_none_or(str::is_empty)
                    || owner_tool_permissions(offer.requested_tool.as_deref()) != Some(permissions)
                {
                    return Err(DirectOfferError::InvalidOffer);
                }
            }
            let (offer, generation) = inner
                .pending
                .remove(session_id)
                .ok_or(DirectOfferError::InvalidOffer)?;
            if offer.capability != "device.connect" {
                return Err(DirectOfferError::InvalidOffer);
            }
            (
                offer,
                generation,
                inner.signal_tx.clone(),
                inner.install_proof.clone(),
            )
        };
        self.install_bound_with_permissions(offer, Some(generation), Some(permissions))?;
        if !self.active_direct_session_matches(generation, session_id) {
            return Err(DirectOfferError::InvalidOffer);
        }
        let queued = tx.is_some_and(|tx| {
            tx.try_send(consent_message(
                if remember { "direct_offer_ack_always" } else { "direct_offer_ack" },
                session_id,
                proof.as_deref(),
            ))
            .is_ok()
        });
        if !queued {
            self.revoke_connection(session_id)?;
            return Err(DirectOfferError::State);
        }
        Ok(())
    }
    pub fn set_connection_permissions(
        &self,
        session_id: &str,
        permissions: ConnectionPermissions,
    ) -> Result<(), DirectOfferError> {
        let candidates = scope("device.connect").ok_or(DirectOfferError::InvalidOffer)?;
        let mut inner = self.inner.lock().map_err(|_| DirectOfferError::State)?;
        let active = inner
            .active
            .get_mut(session_id)
            .filter(|offer| offer.expires_at > Utc::now() && offer.capability == "device.connect")
            .ok_or(DirectOfferError::InvalidOffer)?;
        let previous = active.permissions.unwrap_or_default();
        active.permissions = Some(permissions);
        active
            .forward_allowed
            .store(permissions.forward, Ordering::Release);
        active
            .ai_allowed
            .store(permissions.ai_share, Ordering::Release);
        self.registry.allow_scoped(
            active.binding.clone(),
            &permissions.transport_streams(candidates),
        );
        for (index, (before, after)) in [
            (previous.audio, permissions.audio),
            (previous.microphone, permissions.microphone),
            (previous.camera, permissions.camera),
            (previous.mirror, permissions.mirror),
            (previous.voice, permissions.voice),
            (previous.collaboration, permissions.collaboration),
        ]
        .into_iter()
        .enumerate()
        {
            if before != after {
                active.media_authorizations[index].store(false, Ordering::Release);
                active.media_authorizations[index] = Arc::new(AtomicBool::new(after));
            }
        }
        if (previous.network && !permissions.network)
            || (previous.forward && !permissions.forward)
            || (previous.usb && !permissions.usb)
            || (previous.ai_share && !permissions.ai_share)
        {
            if previous.ai_share && !permissions.ai_share {
                if let Some(ai) = self.ai_share() {
                    ai.revoke_peer_session(session_id);
                }
            }
            if let Ok(connections) = self.connections.lock() {
                if let Some(peers) = connections.get(&active.binding) {
                    for peer in peers {
                        peer.close();
                    }
                }
            }
        }
        if previous.ssh && !permissions.ssh {
            self.terminals.stop_binding(&active.binding);
        }
        if previous.files && !permissions.files {
            self.files.stop_binding(&active.binding);
        }
        if previous.audio && !permissions.audio {
            self.audio
                .stop_source(&active.binding, crate::remote_audio::AudioSource::System);
        }
        if previous.microphone && !permissions.microphone {
            self.audio.stop_source(
                &active.binding,
                crate::remote_audio::AudioSource::Microphone,
            );
        }
        if previous.camera && !permissions.camera {
            self.camera.stop_binding(&active.binding);
        }
        if previous.mirror && !permissions.mirror {
            self.mirror.stop_binding(&active.binding);
        }
        if previous.desktop && !permissions.desktop {
            // 会中撤权仅回滚已开启的隐私/输入/虚拟屏覆写，不误触结束会话自动锁屏。
            self.host_control.cancel_binding(&active.binding, false);
        }
        if previous.collaboration && !permissions.collaboration {
            self.collaboration.cancel_binding(&active.binding);
        }
        if previous.voice && !permissions.voice {
            self.voice.stop_binding(&active.binding);
            crate::stop_local_voice_binding(&active.binding);
        }
        if previous.keyboard && !permissions.keyboard || previous.mouse && !permissions.mouse {
            self.desktop_gate.release_bound_input(&active.binding);
        }
        if (permissions.mouse || permissions.keyboard) && !(previous.mouse || previous.keyboard) {
            self.desktop_gate.allow_bound_input(active.binding.clone());
        } else if !permissions.mouse && !permissions.keyboard {
            self.desktop_gate.revoke_bound_input(&active.binding);
        }
        if (previous.ssh && !permissions.ssh) || (previous.files && !permissions.files) {
            if let Ok(manager) = self.ssh_manager.lock() {
                if let Some(manager) = manager.as_ref() {
                    manager.cancel_binding(&active.binding);
                }
            }
        }
        Ok(())
    }
    /// Snapshot permission and its revocable epoch under the same lock. A
    /// queued request from a previous allow cannot survive an off/on toggle.
    fn media_authorization(
        &self,
        binding: &GrantBinding,
        index: usize,
    ) -> Option<(Arc<AtomicBool>, u64)> {
        let inner = self.inner.lock().ok()?;
        let active = inner.binding_active(binding)?;
        if active.binding != *binding
            || active.capability != "device.connect"
            || active.expires_at <= Utc::now()
        {
            return None;
        }
        let permissions = active.permissions?;
        let allowed = [
            permissions.audio,
            permissions.microphone,
            permissions.camera,
            permissions.mirror,
            permissions.voice,
            permissions.collaboration,
        ];
        allowed.get(index).copied().filter(|allowed| *allowed)?;
        Some((
            active.media_authorizations[index].clone(),
            active.expires_at.timestamp().max(0) as u64,
        ))
    }
    pub(crate) fn preview_allowed(&self, binding: &GrantBinding) -> bool {
        match self.active_capability(binding).as_deref() {
            Some("screen.share" | "desktop.control") => true,
            Some("device.connect") => self.connection_permissions(binding)
                .is_some_and(|p| p.allows_capture(false)),
            _ => false,
        }
    }

    fn connection_permissions(&self, binding: &GrantBinding) -> Option<ConnectionPermissions> {
        let inner = self.inner.lock().ok()?;
        let active = inner.binding_active(binding)?;
        (active.binding == *binding && active.expires_at > Utc::now())
            .then_some(active.permissions)
            .flatten()
    }
    pub(crate) fn decide_pending_offer(
        &self,
        session_id: &str,
        locally_confirmed: bool,
    ) -> Result<(), DirectOfferError> {
        let (offer, generation, signal_tx, install_proof) = {
            let mut inner = self.inner.lock().map_err(|_| DirectOfferError::State)?;
            if !inner.running || !inner.signal_ready {
                return Err(DirectOfferError::NotReady);
            }
            let (offer, generation) = inner
                .pending
                .remove(session_id)
                .ok_or(DirectOfferError::InvalidOffer)?;
            let signal_tx = inner.signal_tx.clone();
            let install_proof = inner.install_proof.clone();
            (offer, generation, signal_tx, install_proof)
        };
        let message_type = if locally_confirmed {
            self.install_bound(offer, Some(generation))?;
            if !self.active_direct_session_matches(generation, session_id) {
                return Err(DirectOfferError::InvalidOffer);
            }
            "direct_offer_ack"
        } else {
            "direct_offer_reject"
        };
        let queued = signal_tx.is_some_and(|tx| {
            tx.try_send(consent_message(
                message_type,
                session_id,
                install_proof.as_deref(),
            ))
            .is_ok()
        });
        if !queued {
            if locally_confirmed {
                self.revoke_connection(session_id)?;
            }
            return Err(DirectOfferError::State);
        }
        Ok(())
    }
    #[cfg(test)]
    fn handle_json(&self, text: &str) {
        let kind = serde_json::from_str::<serde_json::Value>(text)
            .ok()
            .and_then(|v| {
                v.get("type")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            });
        match kind.as_deref() {
            Some("direct_offer") => {
                let _ = self.install_json(text);
            }
            Some("direct_revoke") => {
                let _ = self.revoke_json(text);
            }
            _ => {}
        }
    }
    #[cfg(test)]
    fn install_json(&self, text: &str) -> Result<(), DirectOfferError> {
        self.install_bound(parse_offer(text)?, None)
    }
    #[cfg(test)]
    fn revoke_json(&self, text: &str) -> Result<(), DirectOfferError> {
        self.revoke_bound(parse_revoke(text)?, None)
    }
    fn revoke_bound(
        &self,
        revoke: WireRevoke,
        signal_generation: Option<u64>,
    ) -> Result<(), DirectOfferError> {
        let mut inner = self.inner.lock().map_err(|_| DirectOfferError::State)?;
        if signal_generation
            .is_some_and(|generation| !inner.running || inner.signal_generation != generation)
        {
            return Ok(());
        }
        if signal_generation.is_some() && !inner.signal_ready {
            return Ok(());
        }
        inner.pending.remove(&revoke.direct_session_id);
        if let Some(active) = inner.active.remove(&revoke.direct_session_id) {
            self.revoke_active(active);
        }
        Ok(())
    }
    fn install_bound(
        &self,
        offer: WireOffer,
        signal_generation: Option<u64>,
    ) -> Result<(), DirectOfferError> {
        self.install_bound_with_permissions(offer, signal_generation, None)
    }
    fn install_bound_with_permissions(
        &self,
        offer: WireOffer,
        signal_generation: Option<u64>,
        permissions: Option<ConnectionPermissions>,
    ) -> Result<(), DirectOfferError> {
        self.install_offer(offer, signal_generation, permissions, false)
    }
    fn install_offer(
        &self,
        offer: WireOffer,
        signal_generation: Option<u64>,
        permissions: Option<ConnectionPermissions>,
        automatic: bool,
    ) -> Result<(), DirectOfferError> {
        if offer.capability == "device.connect"
            && (!offer.requires_local_confirmation || permissions.is_none())
        {
            return Err(DirectOfferError::InvalidOffer);
        }
        let mut inner = self.inner.lock().map_err(|_| DirectOfferError::State)?;
        // Read policy and install the binding under the same lock as revocation.
        if (matches!(
            offer.capability.as_str(),
            "screen.share" | "desktop.control"
        ) && !inner.desktop_consent)
            || (matches!(
                offer.capability.as_str(),
                "clipboard.read" | "clipboard.write"
            ) && !inner.clipboard_consent)
            || (signal_generation.is_some()
                && !offer.requires_local_confirmation
                && !inner.unattended_access_enabled)
            || offer.accept_deadline() <= Utc::now()
        {
            return Err(DirectOfferError::InvalidOffer);
        }
        if automatic
            && auto_permissions(&offer, inner.resident_allowances(&offer)) != Some(permissions)
        {
            return Err(DirectOfferError::InvalidOffer);
        }
        let resident_tool = if automatic && !offer.owner_connection() {
            match (offer.capability.as_str(), offer.requested_tool.as_deref()) {
                ("ssh.terminal", _) | ("device.connect", Some("terminal")) => {
                    Some(ResidentTool::Ssh)
                }
                ("port.forward", _) | ("device.connect", Some("forward")) => {
                    Some(ResidentTool::Forward)
                }
                ("usb.control", _) | ("device.connect", Some("usb")) => Some(ResidentTool::Usb),
                _ => None,
            }
        } else {
            None
        };
        let binding = GrantBinding {
            session_grant_id: format!("direct:{}", offer.direct_session_id),
            access_grant_id: offer.access_grant_id,
            nonce: offer.nonce,
        };
        binding
            .validate_shape()
            .map_err(|_| DirectOfferError::InvalidOffer)?;
        if signal_generation
            .is_some_and(|generation| !inner.running || inner.signal_generation != generation)
        {
            return Ok(());
        }
        if signal_generation.is_some()
            && (!inner.signal_ready
                || inner
                    .account_epoch
                    .as_ref()
                    .is_some_and(|e| !e.load(Ordering::Acquire)))
        {
            return Err(DirectOfferError::InvalidOffer);
        }
        if !inner
            .connection_methods
            .allows_offer(&offer.capability, offer.credential_kind.as_deref())
        {
            return Err(DirectOfferError::InvalidOffer);
        }
        self.revoke_matching(&mut inner, |active| active.expires_at <= Utc::now());
        if inner.active.len() >= 8
            || inner.active.contains_key(&offer.direct_session_id)
            || inner
                .active
                .values()
                .any(|active| active.binding == binding)
        {
            return Err(DirectOfferError::InvalidOffer);
        }
        inner.generation += 1;
        let requested_tool = offer
            .requested_tool
            .as_deref()
            .and_then(supported_requested_tool)
            .map(str::to_owned);
        let active = ActiveOffer {
            resident_tool,
            media_authorizations: std::array::from_fn(|_| Arc::new(AtomicBool::new(true))),
            forward_allowed: Arc::new(AtomicBool::new(permissions.is_some_and(|p| p.forward))),
            ai_allowed: Arc::new(AtomicBool::new(permissions.is_some_and(|p| p.ai_share))),
            credential_kind: offer.credential_kind.clone(),
            allowed_ssh_username: offer.allowed_username.clone(),
            requested_tool,
            permissions,
            requester: offer.requester_account_id.clone(),
            session_id: offer.direct_session_id,
            capability: offer.capability.clone(),
            expires_at: offer.expires_at,
            binding: binding.clone(),
            generation: inner.generation,
            ever_connected: false,
        };
        let candidate_streams = scope(&offer.capability).ok_or(DirectOfferError::InvalidOffer)?;
        if offer.capability == "device.connect" {
            let approved_streams = permissions
                .ok_or(DirectOfferError::InvalidOffer)?
                .transport_streams(candidate_streams);
            self.registry
                .allow_scoped(binding.clone(), &approved_streams);
        } else {
            self.registry
                .allow_scoped(binding.clone(), candidate_streams);
        }
        if offer.capability == "desktop.control"
            || permissions.is_some_and(|value| value.mouse || value.keyboard)
        {
            self.desktop_gate.allow_bound_input(binding.clone());
        }
        let generation = active.generation;
        let expiry = active.expires_at;
        let session_id = active.session_id.clone();
        let auto_ai_peer = if automatic && permissions.is_some_and(|p| p.ai_share) {
            let pid = active
                .requester
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("session:{session_id}"));
            let plabel = active
                .requester
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("Session {}", &session_id[..session_id.len().min(8)]));
            Some((pid, plabel))
        } else {
            None
        };
        inner.active.insert(session_id.clone(), active);
        drop(inner);
        if let Some((pid, plabel)) = auto_ai_peer {
            if let Some(ai) = self.ai_share() {
                let _ = ai.sync_peer_session_grant(&session_id, &pid, &plabel, true, None, None);
            }
        }
        let agent = self.clone();
        // Synchronous IPC commands can accept offers outside a Tokio context.
        tauri::async_runtime::spawn(async move {
            // Durable proxy sessions end through explicit revocation/transport cleanup.
            if expiry.timestamp() == 253402300799 {
                return;
            }
            let delay = (expiry - Utc::now()).to_std().unwrap_or(Duration::ZERO);
            tokio::time::sleep(delay).await;
            if let Ok(mut inner) = agent.inner.lock() {
                if inner
                    .active
                    .get(&session_id)
                    .is_some_and(|a| a.generation == generation && a.expires_at <= Utc::now())
                {
                    if let Some(active) = inner.active.remove(&session_id) {
                        agent.revoke_active(active);
                    }
                }
            }
        });
        Ok(())
    }
    fn expire_now(&self) -> Result<(), DirectOfferError> {
        let mut inner = self.inner.lock().map_err(|_| DirectOfferError::State)?;
        self.revoke_matching(&mut inner, |active| active.expires_at <= Utc::now());
        inner
            .pending
            .retain(|_, (offer, _)| offer.expires_at > Utc::now());
        Ok(())
    }
}
fn local_lan_addresses() -> Vec<SocketAddr> {
    let mut addresses = get_if_addrs::get_if_addrs()
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|interface| match interface.addr {
            get_if_addrs::IfAddr::V4(address)
                if address.ip.is_private() || address.ip.is_link_local() =>
            {
                Some(SocketAddr::new(IpAddr::V4(address.ip), 0))
            }
            get_if_addrs::IfAddr::V6(address) if is_lan_ipv6(address.ip) => {
                let scope_id = if is_link_local_ipv6(address.ip) {
                    interface_scope_id(&interface.name)?
                } else {
                    0
                };
                Some(SocketAddr::V6(SocketAddrV6::new(
                    address.ip, 0, 0, scope_id,
                )))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    addresses.sort();
    addresses.dedup();
    if addresses.is_empty() {
        vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)]
    } else {
        addresses
    }
}

fn is_lan_ipv6(address: Ipv6Addr) -> bool {
    (address.segments()[0] & 0xfe00) == 0xfc00 || is_link_local_ipv6(address)
}

fn is_link_local_ipv6(address: Ipv6Addr) -> bool {
    (address.segments()[0] & 0xffc0) == 0xfe80
}

#[cfg(unix)]
fn interface_scope_id(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

#[cfg(not(unix))]
fn interface_scope_id(_name: &str) -> Option<u32> {
    None
}

fn socket_with_port(address: SocketAddr, port: u16) -> SocketAddr {
    match address {
        SocketAddr::V4(mut address) => {
            address.set_port(port);
            SocketAddr::V4(address)
        }
        SocketAddr::V6(address) => SocketAddr::V6(SocketAddrV6::new(
            *address.ip(),
            port,
            address.flowinfo(),
            address.scope_id(),
        )),
    }
}

fn is_allowed_peer_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map_or(ip.is_loopback() || is_lan_ipv6(ip), |mapped| {
                mapped.is_loopback() || mapped.is_private() || mapped.is_link_local()
            }),
    }
}

fn bind_lan_socket(use_ipv6: bool) -> Result<UdpSocket, DirectOfferError> {
    if !use_ipv6 {
        return UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
            .map_err(|_| DirectOfferError::State);
    }
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|_| DirectOfferError::State)?;
    socket
        .set_only_v6(false)
        .map_err(|_| DirectOfferError::State)?;
    socket
        .bind(&SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).into())
        .map_err(|_| DirectOfferError::State)?;
    Ok(socket.into())
}

fn bind_turn_endpoint(
    certificate: rustls::pki_types::CertificateDer<'static>,
    key: rustls::pki_types::PrivatePkcs8KeyDer<'static>,
    credentials: crate::turn::TurnCredentials,
) -> Result<CtunEndpoint, DirectOfferError> {
    let bind = || CtunEndpoint::bind_pinned_identity_via_turn(certificate, key, credentials);
    let result = match tokio::runtime::Handle::try_current() {
        Ok(handle) => tokio::task::block_in_place(|| handle.block_on(bind())),
        Err(_) => {
            let runtime = tokio::runtime::Runtime::new().map_err(|_| DirectOfferError::State)?;
            runtime.block_on(bind())
        }
    };
    result.map_err(|_| DirectOfferError::State)
}

fn build_forward_map(
    forward_policies: Vec<PortForwardDestinationPolicy>,
) -> HashMap<String, port_forward::ForwardDestination> {
    // Only enabled destinations are published to peers or reachable via TcpForward.
    forward_policies
        .into_iter()
        .filter(|policy| policy.enabled)
        .filter_map(|policy| {
            port_forward::ForwardDestination::private_or_loopback(
                policy.label.clone(),
                policy.address,
            )
            .ok()
            .map(|destination| (policy.label, destination))
        })
        .collect()
}

impl LocalEndpointService {
    pub fn update_forwards(&self, forward_policies: Vec<PortForwardDestinationPolicy>) {
        if let Ok(mut guard) = self.forwards.write() {
            *guard = build_forward_map(forward_policies);
        }
    }
    /// Explicitly creates an ephemeral certificate/key and binds the native
    /// endpoint on an OS-selected UDP port. It publishes local/LAN
    /// candidates and, when configured, a native-STUN server-reflexive
    /// candidate. There is no user supplied bind address, certificate, key or
    /// candidate.
    pub fn start(
        agent: DirectOfferAgent,
        ssh_manager: Arc<SshManager>,
        local_user: String,
        forward_policies: Vec<PortForwardDestinationPolicy>,
    ) -> Result<Self, DirectOfferError> {
        Self::start_with_networks(agent, ssh_manager, local_user, forward_policies, Vec::new())
    }

    pub fn start_with_networks(
        agent: DirectOfferAgent,
        ssh_manager: Arc<SshManager>,
        local_user: String,
        forward_policies: Vec<PortForwardDestinationPolicy>,
        allowed_networks: Vec<String>,
    ) -> Result<Self, DirectOfferError> {
        Self::start_with_networks_and_turn(
            agent,
            ssh_manager,
            local_user,
            forward_policies,
            allowed_networks,
            None,
        )
    }

    pub fn start_with_networks_and_turn(
        agent: DirectOfferAgent,
        ssh_manager: Arc<SshManager>,
        local_user: String,
        forward_policies: Vec<PortForwardDestinationPolicy>,
        allowed_networks: Vec<String>,
        turn_credentials: Option<crate::turn::TurnCredentials>,
    ) -> Result<Self, DirectOfferError> {
        Self::start_with_managed_relay(
            agent,
            ssh_manager,
            local_user,
            forward_policies,
            allowed_networks,
            turn_credentials,
            None,
        )
    }

    pub(crate) fn start_with_managed_relay(
        agent: DirectOfferAgent,
        ssh_manager: Arc<SshManager>,
        local_user: String,
        forward_policies: Vec<PortForwardDestinationPolicy>,
        allowed_networks: Vec<String>,
        turn_credentials: Option<crate::turn::TurnCredentials>,
        managed_relay: Option<&crate::control_plane_client::ManagedRelayAssignment>,
    ) -> Result<Self, DirectOfferError> {
        let allowed_networks = allowed_networks
            .into_iter()
            .filter_map(|network| network.parse::<ipnet::IpNet>().ok())
            .collect::<Vec<_>>();
        if let Ok(mut registered) = agent.ssh_manager.lock() {
            *registered = Some(ssh_manager.clone());
        }
        let target = SshTarget {
            host: "127.0.0.1".into(),
            user: local_user,
            port: 22,
        };
        crate::ssh_session::validate_target(&target).map_err(|_| DirectOfferError::State)?;
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .map_err(|_| DirectOfferError::State)?;
        let certificate = certified.cert.der().clone();
        let key_der = certified.signing_key.serialize_der();
        let relay_address = if let Some(assigned) = managed_relay {
            Some(assigned.address)
        } else {
            std::env::var("AIXNN_OPAQUE_RELAY_ADDRESS")
                .ok()
                .filter(|value| !value.trim().is_empty())
                .map(|value| {
                    value
                        .parse::<SocketAddr>()
                        .map_err(|_| DirectOfferError::State)
                })
                .transpose()?
        };
        let relay_route = if let Some(assigned) = managed_relay {
            Some(assigned.route.clone())
        } else {
            relay_address.map(|_| {
                let mut material = Vec::with_capacity(key_der.len() + 32);
                material.extend_from_slice(certificate.as_ref());
                material.extend_from_slice(&key_der);
                material.extend_from_slice(
                    &Utc::now()
                        .timestamp_nanos_opt()
                        .unwrap_or_default()
                        .to_be_bytes(),
                );
                format!("relay-{:x}", Sha256::digest(material))
            })
        };
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key_der.clone());
        let lan_addresses = local_lan_addresses();
        let stun_server = std::env::var("AIXNN_STUN_SERVER")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(|value| {
                crate::stun_probe::parse_server(&value).map_err(|_| DirectOfferError::State)
            })
            .transpose()?;
        let use_ipv6 = lan_addresses.iter().any(|address| address.ip().is_ipv6())
            && stun_server.as_ref().is_none_or(|server| server.is_ipv6());
        let mut server_reflexive_candidate = None;
        let mut turn_candidate = None;
        let mut relay_endpoint: Option<Arc<CtunEndpoint>> = None;
        let endpoint = Arc::new(
            if let (Some(relay), Some(route)) = (relay_address, relay_route.as_deref()) {
                let relay_key = rustls::pki_types::PrivatePkcs8KeyDer::from(key_der.clone());
                let bound_relay = if let Some(assigned) = managed_relay {
                    CtunEndpoint::bind_pinned_identity_via_relay_with_websocket(
                        certificate.clone(),
                        relay_key,
                        relay,
                        route,
                        assigned.websocket_url.as_deref(),
                    )
                    .map_err(|_| DirectOfferError::State)?
                } else {
                    CtunEndpoint::bind_pinned_identity_via_relay(
                        certificate.clone(),
                        relay_key,
                        relay,
                        route,
                    )
                    .map_err(|_| DirectOfferError::State)?
                };
                // Bind a real local LAN/STUN listener with the same pinned
                // identity alongside the relay socket so same-LAN peers connect
                // directly without waiting on or traversing the relay.
                let lan_listener = quinn::default_runtime().and_then(|runtime| {
                    let socket = bind_lan_socket(use_ipv6).ok()?;
                    if let Some(server) = stun_server {
                        if server.is_ipv6() == use_ipv6 {
                            if let Ok(discovered) = crate::stun_probe::discover(&socket, server) {
                                server_reflexive_candidate = Some(discovered);
                            }
                        }
                    }
                    CtunEndpoint::bind_pinned_identity_with_socket(
                        certificate.clone(),
                        key,
                        socket,
                        runtime,
                    )
                    .ok()
                });
                if let Some(lan_ep) = lan_listener {
                    relay_endpoint = Some(Arc::new(bound_relay));
                    lan_ep
                } else {
                    bound_relay
                }
            } else if let Some(credentials) = turn_credentials
                .or(crate::turn::credentials_from_environment()
                    .map_err(|_| DirectOfferError::State)?)
            {
                let endpoint = bind_turn_endpoint(certificate.clone(), key, credentials)?;
                turn_candidate = Some(endpoint.local_addr().map_err(|_| DirectOfferError::State)?);
                endpoint
            } else {
                let runtime = quinn::default_runtime().ok_or(DirectOfferError::State)?;
                let socket = bind_lan_socket(use_ipv6)?;
                if let Some(server) = stun_server {
                    if server.is_ipv6() != use_ipv6 {
                        return Err(DirectOfferError::State);
                    }
                    server_reflexive_candidate = Some(
                        crate::stun_probe::discover(&socket, server)
                            .map_err(|_| DirectOfferError::State)?,
                    );
                }
                CtunEndpoint::bind_pinned_identity_with_socket(
                    certificate.clone(),
                    key,
                    socket,
                    runtime,
                )
                .map_err(|_| DirectOfferError::State)?
            },
        );
        let port = endpoint
            .local_addr()
            .map_err(|_| DirectOfferError::State)?
            .port();
        let mut candidates = turn_candidate
            .map(|candidate| vec![candidate])
            .unwrap_or_else(|| {
                lan_addresses
                    .into_iter()
                    .filter(|address| use_ipv6 || address.ip().is_ipv4())
                    .map(|address| socket_with_port(address, port))
                    .collect::<Vec<_>>()
            });
        if let Some(candidate) = server_reflexive_candidate {
            crate::device_information::observe_public_ip(candidate.ip());
        }
        let allow_public_sources = server_reflexive_candidate
            .as_ref()
            .is_some_and(SocketAddr::is_ipv4);
        if let Some(candidate) = server_reflexive_candidate {
            if candidate.is_ipv4() && !candidates.contains(&candidate) {
                candidates.push(candidate);
            }
        }
        let candidates =
            if candidates.is_empty() || (relay_address.is_some() && relay_endpoint.is_none()) {
                vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)]
            } else {
                candidates
            };
        let candidate = *candidates.first().ok_or(DirectOfferError::State)?;
        let expires_at = Utc::now() + chrono::Duration::minutes(5);
        let runtime = Arc::new(Mutex::new(LocalEndpointRuntime {
            stopped: false,
            retired: false,
            lease_until: expires_at,
            connections: Vec::new(),
        }));
        let forwards = Arc::new(std::sync::RwLock::new(build_forward_map(forward_policies)));
        let service = Self {
            agent: agent.clone(),
            endpoint: endpoint.clone(),
            relay_endpoint: relay_endpoint.clone(),
            runtime: runtime.clone(),
            candidate,
            candidates,
            certificate_der_b64: URL_SAFE_NO_PAD.encode(certificate.as_ref()),
            fingerprint: endpoint
                .certificate_fingerprint()
                .trim_start_matches("sha256:")
                .to_owned(),
            expires_at,
            relay: relay_address.zip(relay_route),
            turn_candidate,
            forwards: forwards.clone(),
            allow_public_sources,
        };
        let executor = Arc::new(FixedLocalSshExecutor {
            manager: ssh_manager,
            target,
        });
        let allowed_networks = Arc::new(allowed_networks);
        let primary_is_relay = relay_address.is_some() && relay_endpoint.is_none();
        spawn_endpoint_accept_worker(
            agent.clone(),
            endpoint.clone(),
            runtime.clone(),
            executor.clone(),
            forwards.clone(),
            allowed_networks.clone(),
            primary_is_relay,
            turn_candidate.is_some(),
            allow_public_sources,
        );
        if let Some(relay_ep) = relay_endpoint.clone() {
            spawn_endpoint_accept_worker(
                agent.clone(),
                relay_ep,
                runtime.clone(),
                executor,
                forwards,
                allowed_networks,
                true,
                false,
                false,
            );
        }
        let expiry_endpoint = service.endpoint.clone();
        let expiry_relay_endpoint = service.relay_endpoint.clone();
        let expiry_runtime = service.runtime.clone();
        let expiry_agent = service.agent.clone();
        tokio::spawn(async move {
            // The control plane keeps this advertisement alive while device
            // signaling is connected, including through the consent wait.
            // Closing the socket at the original publication time leaves that
            // advertisement pointed at a dead port, so the peer times out
            // after the invitation is accepted.
            let mut deadline = expires_at;
            loop {
                let delay = (deadline - Utc::now()).to_std().unwrap_or(Duration::ZERO);
                tokio::time::sleep(delay).await;
                let (stopped, retired) = expiry_runtime
                    .lock()
                    .map(|runtime| (runtime.stopped, runtime.retired))
                    .unwrap_or((true, true));
                if stopped || retired {
                    // Explicit stop or graceful retirement owns teardown now.
                    // Never revoke bindings a replacement endpoint may own.
                    break;
                }
                if expiry_agent.transport_advertisement_active() {
                    deadline = Utc::now() + chrono::Duration::seconds(20);
                    if let Ok(mut runtime) = expiry_runtime.lock() {
                        runtime.lease_until = deadline;
                    }
                    continue;
                }
                close_local_endpoint(
                    &expiry_endpoint,
                    expiry_relay_endpoint.as_deref(),
                    &expiry_runtime,
                );
                let _ = expiry_agent.revoke_current_binding();
                break;
            }
        });
        Ok(service)
    }
    pub fn candidate(&self) -> String {
        self.candidate.to_string()
    }
    pub fn candidates(&self) -> Vec<String> {
        self.candidates.iter().map(ToString::to_string).collect()
    }
    pub async fn register_relay(&self, registration: &str) -> Result<(), DirectOfferError> {
        if self.relay.is_none() {
            return Err(DirectOfferError::State);
        }
        let target = self.relay_endpoint.as_ref().unwrap_or(&self.endpoint);
        target
            .register_relay(registration)
            .await
            .map_err(|_| DirectOfferError::State)
    }
    pub fn relay_metadata(&self) -> Option<(String, String)> {
        self.relay
            .as_ref()
            .map(|(address, route)| (address.to_string(), route.clone()))
    }

    /// Returns whether the active relay registration still has a healthy
    /// keepalive acknowledgement and unexpired token (always `true` without relay).
    pub fn is_relay_healthy(&self) -> bool {
        if self.relay.is_none() {
            return true;
        }
        self.relay_endpoint
            .as_ref()
            .unwrap_or(&self.endpoint)
            .is_relay_healthy()
    }

    /// Returns remaining lifetime of the registered relay token when relay-backed.
    pub fn relay_token_remaining(&self) -> Option<Duration> {
        if self.relay.is_none() {
            return None;
        }
        self.relay_endpoint
            .as_ref()
            .unwrap_or(&self.endpoint)
            .relay_token_remaining()
    }

    /// Returns `true` when the published relay is unhealthy (missed ACKs or NAT
    /// rebind) or within 90s of token expiry so maintenance rotates proactively.
    pub fn relay_needs_rotation(&self) -> bool {
        self.relay.is_some()
            && (!self.is_relay_healthy()
                || self
                    .relay_token_remaining()
                    .is_some_and(|rem| rem <= Duration::from_secs(90)))
    }

    /// Returns `true` when a draining listener's relay token is within 180s of
    /// expiry and should be renewed in place to keep live QUIC tunnels alive.
    /// 阈值设为 180s，早于发起端 150s 续期窗口，确保服务端 relay_assignments 先完成延长。
    pub fn relay_needs_renewal(&self) -> bool {
        self.relay.is_some()
            && self
                .relay_token_remaining()
                .is_some_and(|rem| rem <= Duration::from_secs(180))
    }

    /// Returns only the route name when relay-backed (used to renew draining routes).
    pub fn relay_route(&self) -> Option<String> {
        self.relay.as_ref().map(|(_, route)| route.clone())
    }

    /// Returns whether this listener still holds non-closed QUIC connections.
    pub fn has_live_connections(&self) -> bool {
        self.runtime
            .lock()
            .map(|runtime| {
                !runtime.stopped && runtime.connections.iter().any(|conn| !conn.is_closed())
            })
            .unwrap_or(false)
    }
    pub fn turn_candidate(&self) -> Option<SocketAddr> {
        self.turn_candidate
    }
    pub fn certificate_der_b64(&self) -> &str {
        &self.certificate_der_b64
    }
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
    pub fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }
    pub fn is_stopped(&self) -> bool {
        self.runtime
            .lock()
            .map(|runtime| runtime.stopped)
            .unwrap_or(true)
    }
    pub fn status(&self) -> LocalEndpointStatus {
        let now = Utc::now();
        let (stopped, lease_until) = self
            .runtime
            .lock()
            .map(|runtime| (runtime.stopped, runtime.lease_until))
            .unwrap_or((true, self.expires_at));
        let running = !stopped && lease_until > now;
        LocalEndpointStatus {
            running,
            state: if running {
                "listening"
            } else if !stopped && lease_until <= now {
                "expired"
            } else {
                "stopped"
            },
            candidate_count: self.candidates.len(),
            candidate: running.then(|| self.candidate()),
            certificate_fingerprint: running.then(|| self.fingerprint.clone()),
            expires_at: running.then_some(self.expires_at),
            reachability: if self.relay.is_some() {
                "opaque-QUIC relay"
            } else if self.turn_candidate.is_some() {
                "TURN relay; allocation and permission active"
            } else if self.candidate.ip().is_loopback() {
                "loopback-only; native STUN not configured"
            } else if self.allow_public_sources {
                "local-LAN plus native STUN candidate; TURN not configured"
            } else {
                "local-LAN only; native STUN not configured"
            },
        }
    }
    /// Stops only this endpoint's transport sockets without revoking `agent`
    /// grants that a replacement endpoint now serves.
    pub fn stop_transport(&self) {
        close_local_endpoint(
            &self.endpoint,
            self.relay_endpoint.as_deref(),
            &self.runtime,
        );
    }
    /// Keeps a replaced listener alive briefly so any invitation discovered
    /// right before rotation can still complete its post-consent handshake.
    pub fn retire_gracefully(&self, grace: Duration) {
        if let Ok(mut runtime) = self.runtime.lock() {
            if runtime.stopped {
                return;
            }
            runtime.retired = true;
        }
        let endpoint = self.endpoint.clone();
        let relay_endpoint = self.relay_endpoint.clone();
        let runtime = self.runtime.clone();
        tokio::spawn(async move {
            tokio::time::sleep(grace).await;
            loop {
                let should_wait = runtime
                    .lock()
                    .map(|mut state| {
                        if state.stopped {
                            return false;
                        }
                        state.connections.retain(|conn| !conn.is_closed());
                        !state.connections.is_empty()
                    })
                    .unwrap_or(false);
                if !should_wait {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            close_local_endpoint(&endpoint, relay_endpoint.as_deref(), &runtime);
        });
    }
    pub fn stop(&self) {
        close_local_endpoint(
            &self.endpoint,
            self.relay_endpoint.as_deref(),
            &self.runtime,
        );
        let _ = self.agent.revoke_current_binding();
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_endpoint_accept_worker(
    agent: DirectOfferAgent,
    endpoint: Arc<CtunEndpoint>,
    runtime: Arc<Mutex<LocalEndpointRuntime>>,
    executor: Arc<FixedLocalSshExecutor>,
    forwards: Arc<std::sync::RwLock<HashMap<String, port_forward::ForwardDestination>>>,
    allowed_networks: Arc<Vec<ipnet::IpNet>>,
    is_relay_listener: bool,
    has_turn_candidate: bool,
    allow_public_sources: bool,
) {
    tokio::spawn(async move {
        while let Ok(connection) = agent.accept_direct(&endpoint).await {
            let peer_ip = connection.remote_addr().ip();
            let baseline_allowed = is_allowed_peer_address(peer_ip);
            let allowed = (is_relay_listener
                || has_turn_candidate
                || allow_public_sources
                || baseline_allowed)
                && (allowed_networks.is_empty()
                    || allowed_networks
                        .iter()
                        .any(|network| network.contains(&peer_ip)));
            crate::android_diag_log(&format!(
                "accept_direct: peer_ip={} is_relay={} allow_public={} allowed={}",
                peer_ip, is_relay_listener, allow_public_sources, allowed
            ));
            if !allowed {
                connection.close();
                continue;
            }
            let Ok(mut state) = runtime.lock() else {
                connection.close();
                return;
            };
            if state.stopped {
                connection.close();
                return;
            }
            state
                .connections
                .retain(|connection| !connection.is_closed());
            if state.connections.len() >= MAX_ENDPOINT_CONNECTIONS {
                connection.close();
                continue;
            }
            state.connections.push(connection.clone());
            drop(state);
            let executor = executor.clone();
            let forwards = forwards.clone();
            let agent = agent.clone();
            // Construct ownership before spawning: cancellation before the
            // worker's first poll must also release its admitted slot.
            let cleanup = EndpointConnectionCleanup {
                runtime: runtime.clone(),
                connection: connection.clone(),
            };
            tokio::spawn(async move {
                let _cleanup = cleanup;
                serve_direct_connection(agent, connection, executor, forwards).await;
            });
        }
    });
}

impl DirectOfferAgent {
    /// Returns whether an unaccepted invitation is still waiting for local
    /// consent. Active sessions do NOT block endpoint rotation because
    /// `LocalEndpointService::retire_gracefully` keeps existing listeners open.
    pub fn has_pending_consent(&self) -> bool {
        let Ok(inner) = self.inner.lock() else {
            return false;
        };
        let now = Utc::now();
        inner.pending.values().any(|(offer, _)| offer.accept_deadline() > now)
    }

    /// Returns whether a pending consent prompt or a live (unconnected-yet or
    /// open-QUIC) active session exists. Uses the same lock order (`inner` ->
    /// `connections`) and liveness predicate as `status()` so closed zombie
    /// entries never freeze endpoint maintenance.
    pub fn has_pending_or_active_session(&self) -> bool {
        let Ok(inner) = self.inner.lock() else {
            return false;
        };
        let now = Utc::now();
        if inner.pending.values().any(|(offer, _)| offer.accept_deadline() > now) {
            return true;
        }
        let Ok(connections) = self.connections.lock() else {
            return false;
        };
        inner.active.values().any(|active| {
            active.expires_at > now
                && (!active.ever_connected
                    || connections
                        .get(&active.binding)
                        .is_some_and(|list| list.iter().any(|conn| !conn.is_closed())))
        })
    }

    /// The published candidates stay reachable while signaling is current or a
    /// consent/session is still using this listener.
    fn transport_advertisement_active(&self) -> bool {
        let Ok(inner) = self.inner.lock() else {
            return true;
        };
        let now = Utc::now();
        let offer_in_use = inner
            .pending
            .values()
            .any(|(offer, _)| offer.accept_deadline() > now)
            || inner.active.values().any(|active| active.expires_at > now);
        if offer_in_use {
            return true;
        }
        inner.running
            && (inner.signal_ready
                || inner
                    .last_signal_at
                    .is_some_and(|last| last.elapsed() < Duration::from_secs(90)))
    }
}

fn capability_allows_frame(capability: &str, kind: CtunStreamKind) -> bool {
    scope(capability).is_some_and(|kinds| kinds.contains(&kind))
}

// Own the endpoint's transport slot before reading any grant. Every exit path,
// including cancellation and malformed/expired first frames, returns the slot.
struct EndpointConnectionCleanup {
    runtime: Arc<Mutex<LocalEndpointRuntime>>,
    connection: CtunConnection,
}
impl Drop for EndpointConnectionCleanup {
    fn drop(&mut self) {
        self.connection.close();
        if let Ok(mut runtime) = self.runtime.lock() {
            runtime.connections.retain(|connection| {
                connection.stable_id() != self.connection.stable_id() && !connection.is_closed()
            });
        }
    }
}

struct ToolConnectionCleanup {
    agent: DirectOfferAgent,
    binding: GrantBinding,
}
impl Drop for ToolConnectionCleanup {
    fn drop(&mut self) {
        if let Ok(mut connections) = self.agent.connections.lock() {
            // Serialize teardown with the next owner of this binding.
            self.agent.desktop_gate.revoke_bound_input(&self.binding);
            self.agent.terminals.stop_binding(&self.binding);
            self.agent.files.stop_binding(&self.binding);
            self.agent.audio.stop_binding(&self.binding);
            self.agent.voice.stop_binding(&self.binding);
            self.agent.collaboration.cancel_binding(&self.binding);
            crate::stop_local_voice_binding(&self.binding);
            self.agent.camera.stop_binding(&self.binding);
            self.agent.mirror.stop_binding(&self.binding);
            if let Ok(manager) = self.agent.ssh_manager.lock() {
                if let Some(manager) = manager.as_ref() {
                    manager.cancel_binding(&self.binding);
                }
            }
            connections.remove(&self.binding);
        }
        // 在释放 connections 锁之后执行主机控制回滚与可选自动锁屏，确保异常断连/关标签页也必能恢复隐私屏、静音与虚拟屏。
        self.agent.host_control.cancel_binding(&self.binding, true);
    }
}

async fn serve_direct_connection(
    agent: DirectOfferAgent,
    connection: CtunConnection,
    executor: Arc<FixedLocalSshExecutor>,
    forwards: Arc<std::sync::RwLock<HashMap<String, port_forward::ForwardDestination>>>,
) {
    let frame = match tokio::time::timeout(FIRST_FRAME_TIMEOUT, connection.recv()).await {
        Ok(Ok(frame)) => frame,
        _ => {
            connection.close();
            return;
        }
    };
    let binding = frame.binding.clone();
    if !agent.track_connection(&binding, connection.clone()) {
        connection.close();
        return;
    }
    let _cleanup = ToolConnectionCleanup {
        agent: agent.clone(),
        binding: binding.clone(),
    };
    // Keep the preview lifetime strictly inside the authenticated connection.
    let preview = crate::desktop_stream::serve(agent.clone(), connection.clone(), binding.clone());
    tokio::select! {
        _ = preview => (),
        _ = serve_tools(agent, connection, executor, forwards, binding, frame) => (),
    }
}

// Native Windows input can block inside SendInput or the desktop probe.
// Own a FIFO per authenticated session; never run two input calls in parallel.
// This also keeps the async QUIC reactor free while a driver is busy.
#[cfg(any(windows, test))]
struct InputWorker<T> {
    tx: tokio::sync::mpsc::Sender<T>,
    live: Arc<Mutex<bool>>,
}

#[cfg(any(windows, test))]
impl<T: Send + 'static> InputWorker<T> {
    fn start(mut post: impl FnMut(T) -> bool + Send + 'static) -> std::io::Result<Self> {
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let live = Arc::new(Mutex::new(true));
        let guard = live.clone();
        std::thread::Builder::new()
            .name("aixnn-input".into())
            .spawn(move || {
                while let Some(event) = rx.blocking_recv() {
                    let Ok(active) = guard.lock() else { return };
                    if !*active || !post(event) {
                        return;
                    }
                }
            })?;
        Ok(Self { tx, live })
    }
}

#[cfg(any(windows, test))]
impl<T> Drop for InputWorker<T> {
    fn drop(&mut self) {
        // Fence the last native call before ToolConnectionCleanup releases held
        // keys and permits another session to take ownership of this binding.
        if let Ok(mut active) = self.live.lock() {
            *active = false;
        }
    }
}

#[derive(Default)]
struct InputTiming {
    since: Option<Instant>,
    count: u64,
    total_us: u128,
    peak_us: u128,
    queue_peak_us: u128,
}

impl InputTiming {
    fn post(
        &mut self,
        agent: &DirectOfferAgent,
        connection: &CtunConnection,
        binding: &GrantBinding,
        queued: Instant,
        event: crate::ctun::DesktopInputEvent,
    ) -> bool {
        if connection.is_closed() {
            return false;
        }
        // A queued event is not an authorization. Recheck immediately before
        // injection, including permissions reduced while the event was waiting.
        let Some(capability) = agent.active_capability(binding) else { return false };
        if capability == "device.connect" {
            if !agent.connection_permissions(binding).is_some_and(|p| p.allows_input(&event)) {
                return true;
            }
        } else if capability != "desktop.control" {
            return false;
        }
        let started = Instant::now();
        let result = agent.desktop_gate.receive_bound_input(binding, event);
        let us = started.elapsed().as_micros();
        self.count += 1;
        self.total_us += us;
        self.peak_us = self.peak_us.max(us);
        self.queue_peak_us = self.queue_peak_us.max(started.duration_since(queued).as_micros());
        if self.since.get_or_insert(started).elapsed() >= Duration::from_secs(5) {
            crate::desktop_control::append_desktop_stream_diag(&format!(
                "input target count={} avg_us={} max_us={} queue_max_us={}",
                self.count, self.total_us / u128::from(self.count), self.peak_us, self.queue_peak_us,
            ));
            *self = Self::default();
        }
        result.is_ok() || capability == "device.connect"
    }
}

// Metadata probes can start processes and read the system credential store.
// Refresh off the receive loop. Never cache grants or OS permission checks.
fn peer_metadata(agent: DirectOfferAgent) -> serde_json::Value {
    let mut info = crate::device_information::snapshot();
    if let Some(ctl) = agent.aix_control() {
        let st = ctl.status_snapshot();
        info["aix_control"] = json!({
            "enabled": st.enabled,
            "installed": st.installed,
            "version": st.version,
            "update_domain": st.update_domain,
        });
    }
    info
}

#[derive(Default)]
struct PeerMetadata {
    last: Option<serde_json::Value>,
    refresh: Option<tokio::task::JoinHandle<serde_json::Value>>,
}

impl PeerMetadata {
    async fn read(&mut self, agent: &DirectOfferAgent) -> Option<serde_json::Value> {
        if self.refresh.as_ref().is_some_and(|task| task.is_finished()) {
            if let Ok(value) = self.refresh.take()?.await {
                self.last = Some(value);
            }
        }
        if self.refresh.is_none() {
            let agent = agent.clone();
            self.refresh = Some(tokio::task::spawn_blocking(move || peer_metadata(agent)));
        }
        if self.last.is_none() {
            self.last = Some(self.refresh.take()?.await.ok()?);
        }
        self.last.clone()
    }
}

async fn serve_tools(
    agent: DirectOfferAgent,
    connection: CtunConnection,
    executor: Arc<FixedLocalSshExecutor>,
    forwards: Arc<std::sync::RwLock<HashMap<String, port_forward::ForwardDestination>>>,
    binding: GrantBinding,
    frame: CtunFrame,
) {
    let mut metadata = PeerMetadata::default();
    let mut media_sequence = 0_u64;
    #[cfg(windows)]
    let mut input_worker = None;
    #[cfg(not(windows))]
    let mut input_timing = InputTiming::default();

    let mut first = Some(frame);
    loop {
        let (frame, reply) = if let Some(frame) = first.take() {
            (frame, None)
        } else {
            match connection.recv_with_reply().await {
                Ok((frame, reply)) => (frame, Some(reply)),
                Err(_) => {
                    connection.close();
                    return;
                }
            }
        };
        if frame.binding != binding {
            connection.close();
            return;
        }
        let Some(capability) = agent.active_capability(&binding) else {
            connection.close();
            return;
        };
        let permissions = agent.connection_permissions(&binding);
        if !capability_allows_frame(&capability, frame.kind) {
            connection.close();
            return;
        }

        if capability == "device.connect"
            && !permissions.is_some_and(|value| value.allows(frame.kind))
            && !matches!(frame.kind, CtunStreamKind::Terminal | CtunStreamKind::Sftp)
        {
            // Denied operations do not tear down the other approved tools.
            if frame.kind != CtunStreamKind::DesktopInput {
                let _ = connection
                    .send(CtunFrame {
                        kind: frame.kind,
                        binding: binding.clone(),
                        payload: b"permission-denied-v1".to_vec(),
                    })
                    .await;
            }
            continue;
        }
        if frame.kind == CtunStreamKind::Media
            && frame
                .payload
                .starts_with(crate::remote_collaboration::PREFIX)
        {
            let authorization = agent.media_authorization(&binding, 5);
            let mouse = agent
                .connection_permissions(&binding)
                .is_some_and(|p| p.mouse);
            let response = if let Some((token, expires)) = &authorization {
                crate::remote_collaboration::handle_frame(
                    agent.collaboration.clone(),
                    frame,
                    *expires,
                    token.clone(),
                    mouse,
                )
                .await
            } else {
                Ok(CtunFrame {
                    kind: CtunStreamKind::Media,
                    binding: binding.clone(),
                    payload: ToolFailure::PermissionDenied.encode(),
                })
            };
            let still_allowed = authorization
                .as_ref()
                .is_some_and(|(token, _)| token.load(Ordering::Acquire))
                && agent.active_capability(&binding).as_deref() == Some("device.connect")
                && agent
                    .connection_permissions(&binding)
                    .is_some_and(|p| p.collaboration && (!mouse || p.mouse));
            if !still_allowed {
                agent.collaboration.cancel_binding(&binding);
            }
            let response = match response {
                Ok(response) if still_allowed => response,
                Ok(_) => CtunFrame {
                    kind: CtunStreamKind::Media,
                    binding: binding.clone(),
                    payload: ToolFailure::PermissionDenied.encode(),
                },
                Err(_) => CtunFrame {
                    kind: CtunStreamKind::Media,
                    binding: binding.clone(),
                    payload: ToolFailure::InvalidFrame.encode(),
                },
            };
            if connection.send(response).await.is_err() {
                return;
            }
            continue;
        }
        if frame.kind == CtunStreamKind::Media
            && frame.payload.starts_with(crate::remote_voice::PREFIX)
        {
            let start_voice = serde_json::from_slice::<crate::remote_voice::VoiceRequest>(
                &frame.payload[crate::remote_voice::PREFIX.len()..],
            )
            .ok()
            .is_some_and(|request| {
                matches!(
                    request.operation,
                    crate::remote_voice::VoiceOperation::Start { .. }
                )
            });
            let authorization = agent.media_authorization(&binding, 4);
            let response = if let Some((token, expires)) = &authorization {
                crate::remote_voice::handle_frame(
                    agent.voice.clone(),
                    frame,
                    *expires,
                    token.clone(),
                )
                .await
            } else {
                Ok(CtunFrame {
                    kind: CtunStreamKind::Media,
                    binding: binding.clone(),
                    payload: ToolFailure::PermissionDenied.encode(),
                })
            };
            let still_allowed = authorization
                .as_ref()
                .is_some_and(|(token, _)| token.load(Ordering::Acquire))
                && agent.active_capability(&binding).as_deref() == Some("device.connect")
                && agent
                    .connection_permissions(&binding)
                    .is_some_and(|p| p.voice);
            if !still_allowed {
                agent.voice.stop_binding(&binding);
                crate::stop_local_voice_binding(&binding);
            }
            let response = match response {
                Ok(response) if still_allowed => response,
                Ok(_) => CtunFrame {
                    kind: CtunStreamKind::Media,
                    binding: binding.clone(),
                    payload: ToolFailure::PermissionDenied.encode(),
                },
                Err(_) => CtunFrame {
                    kind: CtunStreamKind::Media,
                    binding: binding.clone(),
                    payload: ToolFailure::InvalidFrame.encode(),
                },
            };
            if start_voice
                && still_allowed
                && crate::tool_response::check(&response.payload).is_ok()
            {
                agent.notify_sensitive_operation(&binding, "voice_access", "medium", None, 15);
            }
            if connection.send(response).await.is_err() {
                return;
            }
            continue;
        }
        if frame.kind == CtunStreamKind::Media
            && frame.payload.starts_with(crate::remote_audio::PREFIX)
        {
            let parsed_audio = serde_json::from_slice::<crate::remote_audio::AudioRequest>(
                &frame.payload[crate::remote_audio::PREFIX.len()..],
            )
            .ok();
            let source = parsed_audio.as_ref().map(|request| request.source);
            let start_microphone = parsed_audio.as_ref().is_some_and(|request| {
                request.source == crate::remote_audio::AudioSource::Microphone
                    && matches!(
                        request.operation,
                        crate::remote_audio::AudioOperation::Start { .. }
                    )
            });
            let permits_source = |p: ConnectionPermissions| match source {
                Some(crate::remote_audio::AudioSource::System) => p.audio,
                Some(crate::remote_audio::AudioSource::Microphone) => p.microphone,
                None => false,
            };
            let authorization = source.and_then(|source| {
                agent.media_authorization(
                    &binding,
                    if source == crate::remote_audio::AudioSource::System {
                        0
                    } else {
                        1
                    },
                )
            });
            let response = if let Some((token, expires)) = &authorization {
                crate::remote_audio::handle_frame(
                    agent.audio.clone(),
                    frame,
                    *expires,
                    token.clone(),
                )
                .await
            } else {
                Ok(CtunFrame {
                    kind: CtunStreamKind::Media,
                    binding: binding.clone(),
                    payload: ToolFailure::PermissionDenied.encode(),
                })
            };
            let still_allowed = authorization
                .as_ref()
                .is_some_and(|(token, _)| token.load(Ordering::Acquire))
                && agent.active_capability(&binding).as_deref() == Some("device.connect")
                && agent
                    .connection_permissions(&binding)
                    .is_some_and(permits_source);
            if !still_allowed {
                if let Some(source) = source {
                    agent.audio.stop_source(&binding, source);
                }
            }
            let response = match response {
                Ok(response) if still_allowed => response,
                Ok(_) => CtunFrame {
                    kind: CtunStreamKind::Media,
                    binding: binding.clone(),
                    payload: ToolFailure::PermissionDenied.encode(),
                },
                Err(_) => CtunFrame {
                    kind: CtunStreamKind::Media,
                    binding: binding.clone(),
                    payload: ToolFailure::InvalidFrame.encode(),
                },
            };
            if start_microphone
                && still_allowed
                && crate::tool_response::check(&response.payload).is_ok()
            {
                agent.notify_sensitive_operation(&binding, "microphone_access", "high", None, 15);
            }
            if connection.send(response).await.is_err() {
                return;
            }
            // Only an authorized system-audio read can negotiate PCM on
            // its own reply half. Ordinary RPCs and microphones never do.
            if still_allowed {
                if let (Some(reply), Some(request)) = (reply, parsed_audio) {
                    agent.audio.try_stream(&binding, request, connection.clone(), reply);
                }
            }
            continue;
        }
        if frame.kind == CtunStreamKind::Media
            && frame.payload.starts_with(crate::remote_camera::PREFIX)
        {
            let start_camera = serde_json::from_slice::<crate::remote_camera::CameraRequest>(
                &frame.payload[crate::remote_camera::PREFIX.len()..],
            )
            .ok()
            .is_some_and(|request| {
                matches!(
                    request.operation,
                    crate::remote_camera::CameraOperation::Start { .. }
                )
            });
            let authorization = agent.media_authorization(&binding, 2);
            let response = if let Some((token, expires)) = &authorization {
                crate::remote_camera::handle_frame(
                    agent.camera.clone(),
                    frame,
                    *expires,
                    token.clone(),
                )
                .await
            } else {
                Ok(CtunFrame {
                    kind: CtunStreamKind::Media,
                    binding: binding.clone(),
                    payload: ToolFailure::PermissionDenied.encode(),
                })
            };
            let still_allowed = authorization
                .as_ref()
                .is_some_and(|(token, _)| token.load(Ordering::Acquire))
                && agent.active_capability(&binding).as_deref() == Some("device.connect")
                && agent
                    .connection_permissions(&binding)
                    .is_some_and(|p| p.camera);
            if !still_allowed {
                agent.camera.stop_binding(&binding);
            }
            let response = match response {
                Ok(response) if still_allowed => response,
                Ok(_) => CtunFrame {
                    kind: CtunStreamKind::Media,
                    binding: binding.clone(),
                    payload: ToolFailure::PermissionDenied.encode(),
                },
                Err(_) => CtunFrame {
                    kind: CtunStreamKind::Media,
                    binding: binding.clone(),
                    payload: ToolFailure::InvalidFrame.encode(),
                },
            };
            if start_camera
                && still_allowed
                && crate::tool_response::check(&response.payload).is_ok()
            {
                agent.notify_sensitive_operation(&binding, "camera_access", "high", None, 15);
            }
            if connection.send(response).await.is_err() {
                return;
            }
            continue;
        }
        if frame.kind == CtunStreamKind::Media
            && frame.payload.starts_with(crate::remote_mirror::PREFIX)
        {
            let start_mirror = serde_json::from_slice::<crate::remote_mirror::MirrorRequest>(
                &frame.payload[crate::remote_mirror::PREFIX.len()..],
            )
            .ok()
            .is_some_and(|request| {
                matches!(
                    request.operation,
                    crate::remote_mirror::MirrorOperation::Start { .. }
                )
            });
            let authorization = agent.media_authorization(&binding, 3);
            let response = if let Some((token, expires)) = &authorization {
                crate::remote_mirror::handle_frame(
                    agent.mirror.clone(),
                    frame,
                    *expires,
                    token.clone(),
                )
                .await
            } else {
                Ok(CtunFrame {
                    kind: CtunStreamKind::Media,
                    binding: binding.clone(),
                    payload: ToolFailure::PermissionDenied.encode(),
                })
            };
            let still_allowed = authorization
                .as_ref()
                .is_some_and(|(token, _)| token.load(Ordering::Acquire))
                && agent.active_capability(&binding).as_deref() == Some("device.connect")
                && agent
                    .connection_permissions(&binding)
                    .is_some_and(|p| p.mirror);
            if !still_allowed {
                agent.mirror.stop_binding(&binding);
            }
            let response = match response {
                Ok(response) if still_allowed => response,
                Ok(_) => CtunFrame {
                    kind: CtunStreamKind::Media,
                    binding: binding.clone(),
                    payload: ToolFailure::PermissionDenied.encode(),
                },
                Err(_) => CtunFrame {
                    kind: CtunStreamKind::Media,
                    binding: binding.clone(),
                    payload: ToolFailure::InvalidFrame.encode(),
                },
            };
            if start_mirror
                && still_allowed
                && crate::tool_response::check(&response.payload).is_ok()
            {
                agent.notify_sensitive_operation(&binding, "mirror_access", "medium", None, 15);
            }
            if connection.send(response).await.is_err() {
                return;
            }
            continue;
        }
        match frame.kind {
            CtunStreamKind::Terminal | CtunStreamKind::Sftp => {
                // The peer's target field is protocol-shaped only: this
                // executor ignores it and uses the endpoint-owned loopback
                // SSH target plus existing restrictions.
                let operation_capability = if capability == "device.connect" {
                    if permissions.is_some_and(|value| value.allows(frame.kind)) {
                        "device.connect"
                    } else {
                        "denied"
                    }
                } else {
                    &capability
                };
                if crate::ssh_tunnel::is_frame(&frame) {
                    if operation_capability == "denied" {
                        let _ = connection
                            .send(crate::ssh_tunnel::encode_close_frame(
                                binding.clone(),
                                "SSH permission denied",
                            ))
                            .await;
                        return;
                    }
                    agent.notify_sensitive_operation(&binding, "ssh_session", "high", None, 15);
                    let (cancel_tx, cancel_rx) = watch::channel(false);
                    let agent_check = agent.clone();
                    let binding_check = binding.clone();
                    let is_allowed = move || {
                        agent_check.active_capability(&binding_check).is_some_and(|value| {
                            value != "device.connect"
                                || agent_check
                                    .connection_permissions(&binding_check)
                                    .is_some_and(|p| p.ssh)
                        })
                    };
                    let Ok((duplex, pump_handle)) = crate::ssh_tunnel::serve_target_stream(
                        connection.clone(),
                        frame,
                        is_allowed.clone(),
                        cancel_rx.clone(),
                    )
                    .await
                    else {
                        return;
                    };
                    let cancel_watcher_tx = cancel_tx.clone();
                    let mut watch_stop = cancel_rx.clone();
                    let watcher = tokio::spawn(async move {
                        let mut ticker = tokio::time::interval(Duration::from_millis(500));
                        loop {
                            tokio::select! {
                                biased;
                                _ = ticker.tick() => {
                                    if !is_allowed() {
                                        let _ = cancel_watcher_tx.send(true);
                                        break;
                                    }
                                }
                                changed = watch_stop.changed() => {
                                    if changed.is_err() || *watch_stop.borrow() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                    let sshd = agent.embedded_sshd();
                    let allowed_ssh_username = agent.allowed_ssh_username(&binding);
                    tokio::select! {
                        biased;
                        _ = connection.closed() => {
                            let _ = cancel_tx.send(true);
                        }
                        _ = sshd.serve_ctun_stream(duplex, allowed_ssh_username, cancel_rx) => {}
                    }
                    watcher.abort();
                    // Allow the CTUN pump a brief moment to send OP_EOF/OP_CLOSE before aborting.
                    let mut pump = pump_handle;
                    if tokio::time::timeout(Duration::from_millis(500), &mut pump)
                        .await
                        .is_err()
                    {
                        pump.abort();
                    }
                    return;
                }
                if frame.kind == CtunStreamKind::Terminal
                    && frame
                        .payload
                        .starts_with(crate::interactive_terminal::PREFIX)
                {
                    let terminal_sensitive =
                        serde_json::from_slice::<crate::interactive_terminal::RemoteTerminalRequest>(
                            &frame.payload[crate::interactive_terminal::PREFIX.len()..],
                        )
                        .ok()
                        .and_then(|request| match request.operation {
                            crate::interactive_terminal::TerminalOperation::Open { .. } => {
                                Some(("ssh_session", 15_u64))
                            }
                            crate::interactive_terminal::TerminalOperation::Write { .. } => {
                                Some(("ssh_command", 20_u64))
                            }
                            _ => None,
                        });
                    let response = if operation_capability != "denied" {
                        let expires = agent
                            .inner
                            .lock()
                            .ok()
                            .and_then(|inner| {
                                inner
                                    .binding_active(&binding)
                                    .map(|active| active.expires_at.timestamp().max(0) as u64)
                            })
                            .unwrap_or(0);
                        crate::interactive_terminal::handle_frame(
                            agent.terminals.clone(),
                            executor.target.clone(),
                            frame,
                            expires,
                        )
                        .await
                    } else {
                        Ok(CtunFrame {
                            kind: frame.kind,
                            binding: binding.clone(),
                            payload: ToolFailure::PermissionDenied.encode(),
                        })
                    };
                    let allowed = agent.active_capability(&binding).is_some_and(|value| {
                        value != "device.connect"
                            || agent
                                .connection_permissions(&binding)
                                .is_some_and(|p| p.ssh)
                    });
                    if !allowed {
                        agent.terminals.stop_binding(&binding);
                    }
                    match response {
                        Ok(response) => {
                            if allowed {
                                if let Some((kind, throttle)) = terminal_sensitive {
                                    agent.notify_sensitive_operation(
                                        &binding,
                                        kind,
                                        "high",
                                        None,
                                        throttle,
                                    );
                                }
                            }
                            let response = if allowed {
                                response
                            } else {
                                CtunFrame {
                                    kind: CtunStreamKind::Terminal,
                                    binding: binding.clone(),
                                    payload: ToolFailure::PermissionDenied.encode(),
                                }
                            };
                            if connection.send(response).await.is_err() {
                                return;
                            }
                        }
                        Err(_) => {
                            connection.close();
                            return;
                        }
                    }
                    continue;
                }
                if crate::device_files::is_frame(&frame) {
                    let file_sensitive = serde_json::from_slice::<crate::device_files::FileRequest>(
                        &frame.payload[crate::device_files::PREFIX.len()..],
                    )
                    .ok()
                    .and_then(|request| match request.action {
                        crate::device_files::FileAction::Delete { path, .. } => {
                            Some(("file_delete", "high", path))
                        }
                        crate::device_files::FileAction::Rename { path, .. } => {
                            Some(("file_rename", "high", path))
                        }
                        crate::device_files::FileAction::BeginUpload { path, .. } => {
                            Some(("file_upload", "medium", path))
                        }
                        crate::device_files::FileAction::BeginDownload { path } => {
                            Some(("file_download", "high", path))
                        }
                        crate::device_files::FileAction::Mkdir { path } => {
                            Some(("file_mkdir", "medium", path))
                        }
                        _ => None,
                    });
                    let response = crate::device_files::handle_frame(
                        agent.files.clone(),
                        frame,
                        operation_capability,
                    )
                    .await;
                    let allowed = agent.active_capability(&binding).as_deref()
                        == Some("device.connect")
                        && agent
                            .connection_permissions(&binding)
                            .is_some_and(|p| p.files);
                    if !allowed {
                        agent.files.stop_binding(&binding);
                    }
                    match response {
                        Ok(response) => {
                            if allowed {
                                if let Some((kind, severity, path)) = file_sensitive {
                                    let succeeded = response
                                        .payload
                                        .strip_prefix(crate::device_files::PREFIX)
                                        .and_then(|bytes| {
                                            serde_json::from_slice::<crate::device_files::FileResponse>(
                                                bytes,
                                            )
                                            .ok()
                                        })
                                        .is_some_and(|parsed| parsed.error.is_none());
                                    if succeeded {
                                        agent.notify_sensitive_operation(
                                            &binding,
                                            kind,
                                            severity,
                                            Some(&path),
                                            2,
                                        );
                                    }
                                }
                            }
                            let response = if allowed {
                                response
                            } else {
                                CtunFrame {
                                    kind: CtunStreamKind::Sftp,
                                    binding: binding.clone(),
                                    payload: ToolFailure::PermissionDenied.encode(),
                                }
                            };
                            if connection.send(response).await.is_err() {
                                return;
                            }
                        }
                        Err(_) => {
                            connection.close();
                            return;
                        }
                    }
                    continue;
                }
                let operation_capability = operation_capability.to_owned();
                let kind = frame.kind;
                let worker = executor.clone();
                let response = tokio::task::spawn_blocking(move || {
                    ssh_ctun::execute_received(frame, worker.as_ref(), Some(&operation_capability))
                })
                .await;
                // Revoking one tool while a blocking SSH operation runs must
                // also suppress its response, not merely future requests.
                let response = match response {
                    Ok(Ok(response)) => response,
                    _ => {
                        connection.close();
                        return;
                    }
                };
                let allowed = agent.active_capability(&binding).is_some_and(|value| {
                    value != "device.connect"
                        || agent
                            .connection_permissions(&binding)
                            .is_some_and(|p| p.allows(kind))
                });
                if allowed {
                    agent.notify_sensitive_operation(&binding, "ssh_command", "high", None, 10);
                    if connection.send(response).await.is_err() {
                        return;
                    }
                } else if connection
                    .send(CtunFrame {
                        kind,
                        binding: binding.clone(),
                        payload: ToolFailure::PermissionDenied.encode(),
                    })
                    .await
                    .is_err()
                {
                    return;
                }
            }
            CtunStreamKind::TcpForward => {
                if capability == "device.connect" {
                    let (allow_forward, allow_ai) = agent
                        .inner
                        .lock()
                        .ok()
                        .and_then(|inner| {
                            inner
                                .binding_active(&binding)
                                .map(|a| (a.forward_allowed.clone(), a.ai_allowed.clone()))
                        })
                        .unwrap_or_else(|| {
                            (
                                Arc::new(AtomicBool::new(permissions.is_some_and(|p| p.forward))),
                                Arc::new(AtomicBool::new(permissions.is_some_and(|p| p.ai_share))),
                            )
                        });
                    let ai_gw_addr = if allow_ai.load(Ordering::Acquire) {
                        if let Some(ai) = agent.ai_share() {
                            ai.ensure_gateway_running().await.ok()
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if allow_ai.load(Ordering::Acquire) && !allow_forward.load(Ordering::Acquire) {
                        agent.notify_sensitive_operation(
                            &binding,
                            "ai_share_access",
                            "medium",
                            None,
                            20,
                        );
                    } else if allow_forward.load(Ordering::Acquire) {
                        agent.notify_sensitive_operation(
                            &binding,
                            "port_forward",
                            "medium",
                            None,
                            20,
                        );
                    }
                    let policy = crate::network_proxy::ConfiguredForwardPolicy {
                        destinations: forwards.clone(),
                        allow_forward,
                        allow_ai,
                        ai_gateway: Arc::new(Mutex::new(ai_gw_addr)),
                    };
                    let (_cancel, signal) = watch::channel(false);
                    tokio::select! {
                        biased;
                        _ = connection.closed() => {}
                        _ = crate::network_proxy::serve_configured_live_with_policy(connection.clone(), frame, signal, policy) => {}
                    }
                    return;
                }
                let current_forwards = forwards
                    .read()
                    .map(|guard| guard.clone())
                    .unwrap_or_default();
                let label = match port_forward::open_label(&frame) {
                    Ok(label) => label,
                    Err(_) => {
                        connection.close();
                        return;
                    }
                };
                let Some(destination) = current_forwards.get(&label).cloned() else {
                    connection.close();
                    return;
                };
                let (_cancel_tx, cancel) = tokio::sync::watch::channel(false);
                let _ =
                    port_forward::serve_received(connection.clone(), frame, destination, cancel)
                        .await;
                connection.close();
                return;
            }
            CtunStreamKind::NetworkProxy => {
                if capability != "network.proxy"
                    && !(capability == "device.connect" && permissions.is_some_and(|p| p.network))
                {
                    connection.close();
                    return;
                }
                let (_cancel_tx, cancel) = tokio::sync::watch::channel(false);
                agent.notify_sensitive_operation(&binding, "network_proxy", "medium", None, 20);
                // The proxy hub owns the sole CTUN reader for the rest of this
                // connection and dispatches all multiplexed flows itself.
                tokio::select! {
                    biased;
                    _ = connection.closed() => {}
                    _ = crate::network_proxy::serve_received(connection.clone(), frame, cancel) => {}
                }
                return;
            }
            CtunStreamKind::Control => {
                if !matches!(
                    capability.as_str(),
                    "screen.share" | "desktop.control" | "device.connect" | "port.forward"
                ) {
                    connection.close();
                    return;
                }
                let payload = if frame.payload == b"forward-destinations-v1"
                    && matches!(capability.as_str(), "port.forward" | "device.connect")
                {
                    if capability == "device.connect"
                        && !agent
                            .connection_permissions(&binding)
                            .is_some_and(|p| p.forward)
                    {
                        ToolFailure::PermissionDenied.encode()
                    } else {
                        let current_forwards = forwards
                            .read()
                            .map(|guard| guard.clone())
                            .unwrap_or_default();
                        let mut labels: Vec<_> =
                            current_forwards.keys().take(128).cloned().collect();
                        labels.sort();
                        serde_json::to_vec(&labels).unwrap_or_default()
                    }
                } else if capability == "device.connect" && frame.payload == b"ai-share-catalog-v1" {
                    if !agent
                        .connection_permissions(&binding)
                        .is_some_and(|p| p.ai_share)
                    {
                        ToolFailure::PermissionDenied.encode()
                    } else if let Some(ai) = agent.ai_share() {
                        let _ = ai.ensure_gateway_running().await;
                        let session_and_host = agent.inner.lock().ok().and_then(|inner| {
                            inner.binding_active(&binding).map(|a| {
                                (
                                    a.session_id.clone(),
                                    inner.signal_device_id.clone().unwrap_or_default(),
                                )
                            })
                        });
                        match session_and_host {
                            Some((sid, host_id)) => match ai.build_peer_catalog(&sid, &host_id) {
                                Ok(cat) => {
                                    agent.notify_sensitive_operation(
                                        &binding,
                                        "ai_share_access",
                                        "medium",
                                        None,
                                        20,
                                    );
                                    serde_json::to_vec(&cat).unwrap_or_default()
                                }
                                Err(_) => ToolFailure::PermissionDenied.encode(),
                            },
                            None => ToolFailure::PermissionDenied.encode(),
                        }
                    } else {
                        ToolFailure::PermissionDenied.encode()
                    }
                } else if capability == "device.connect" && frame.payload == b"device-info-v1" {
                    let Some(mut info) = metadata.read(&agent).await else { return };
                    #[cfg(target_os = "linux")]
                    if permissions.is_some_and(|p| p.allows_capture(false)) {
                        if let Ok(report) = tokio::task::spawn_blocking(|| {
                            crate::native_video::linux_health::check(false)
                        }).await {
                            info["linux_video"] = json!(report);
                        }
                    }
                    info["permissions"] = json!(permissions);
                    let privacy = crate::desktop_control::privacy_status();
                    info["screen_capture_available"] = json!(
                        privacy.screen_capture == crate::desktop_control::PermissionState::Granted
                    );
                    info["desktop_input_available"] = json!(
                        privacy.accessibility_input
                            == crate::desktop_control::PermissionState::Granted
                    );
                    serde_json::to_vec(&info).unwrap_or_default()
                } else if capability == "device.connect"
                    && crate::aix_control_mcp::is_aix_control_mcp_payload(&frame.payload)
                {
                    use crate::aix_control_mcp::{
                        decode_request, encode_response, AixControlMcpRequest,
                        AixControlMcpResponse, RemoteAixControlStatus,
                    };
                    if !agent
                        .connection_permissions(&binding)
                        .is_some_and(|p| p.aix_control)
                    {
                        ToolFailure::PermissionDenied.encode()
                    } else if let Some(ctl) = agent.aix_control() {
                        match decode_request(&frame.payload) {
                            Err(err) => encode_response(&AixControlMcpResponse {
                                ok: false,
                                error: Some(err),
                                payload: None,
                                status: None,
                            })
                            .unwrap_or_else(|_| ToolFailure::Unsupported.encode()),
                            Ok(AixControlMcpRequest::Status) => {
                                let st = ctl.status_snapshot();
                                encode_response(&AixControlMcpResponse {
                                    ok: true,
                                    error: None,
                                    payload: None,
                                    status: Some(RemoteAixControlStatus {
                                        enabled: st.enabled,
                                        installed: st.installed,
                                        version: st.version,
                                        update_domain: st.update_domain,
                                    }),
                                })
                                .unwrap_or_else(|_| ToolFailure::Unsupported.encode())
                            }
                            Ok(AixControlMcpRequest::JsonRpc { payload }) => {
                                if !ctl.is_enabled() {
                                    encode_response(&AixControlMcpResponse {
                                        ok: false,
                                        error: Some(
                                            "aix-control component is disabled on the target device"
                                                .to_owned(),
                                        ),
                                        payload: None,
                                        status: None,
                                    })
                                    .unwrap_or_else(|_| ToolFailure::PermissionDenied.encode())
                                } else {
                                    agent.notify_sensitive_operation(
                                        &binding,
                                        "aix_control_mcp",
                                        "medium",
                                        None,
                                        20,
                                    );
                                    match ctl.forward_mcp_jsonrpc(payload).await {
                                        Ok(reply) => encode_response(&AixControlMcpResponse {
                                            ok: true,
                                            error: None,
                                            payload: Some(reply),
                                            status: None,
                                        })
                                        .unwrap_or_else(|_| ToolFailure::Unsupported.encode()),
                                        Err(err) => encode_response(&AixControlMcpResponse {
                                            ok: false,
                                            error: Some(err),
                                            payload: None,
                                            status: None,
                                        })
                                        .unwrap_or_else(|_| ToolFailure::Unsupported.encode()),
                                    }
                                }
                            }
                        }
                    } else {
                        encode_response(&AixControlMcpResponse {
                            ok: false,
                            error: Some("aix-control component is unavailable on this device".to_owned()),
                            payload: None,
                            status: None,
                        })
                        .unwrap_or_else(|_| ToolFailure::Unsupported.encode())
                    }
                } else if frame.payload.is_empty() {
                    Vec::new()
                } else if crate::ctun::DisplayInventoryRequest::decode(&frame.payload).is_ok() {
                    if capability == "device.connect"
                        && !permissions.is_some_and(|value| value.desktop || value.screenshot)
                    {
                        ToolFailure::PermissionDenied.encode()
                    } else {
                        let result =
                            tokio::task::spawn_blocking(crate::desktop_control::enumerate_displays)
                                .await;
                        if !agent.active_capability(&binding).is_some_and(|value| {
                            value != "device.connect"
                                || agent
                                    .connection_permissions(&binding)
                                    .is_some_and(|p| p.desktop || p.screenshot)
                        }) {
                            ToolFailure::PermissionDenied.encode()
                        } else {
                            match result {
                                Ok(Ok(displays)) => crate::ctun::encode_display_inventory(
                                    &displays,
                                )
                                .unwrap_or_else(|_| ToolFailure::DisplayUnavailable.encode()),
                                _ => ToolFailure::DisplayUnavailable.encode(),
                            }
                        }
                    }
                } else if crate::remote_host_control::is_host_control_payload(&frame.payload) {
                    use crate::remote_host_control::{
                        decode_request, encode_response, execute_system_action, list_display_modes,
                        HostControlRequest, HostControlResponse,
                        HostSystemAction,
                    };
                    match decode_request(&frame.payload) {
                        Err(err) => encode_response(&HostControlResponse {
                            ok: false,
                            message: Some(err),
                            state: None,
                            display_modes: None,
                            applied_mode: None,
                            peripherals: None,
                        })
                        .unwrap_or_else(|_| ToolFailure::Unsupported.encode()),
                        Ok(req) => {
                            // Register before rechecking permission so revocation either
                            // denies this request or invalidates the queued switch.
                            let display_ticket = matches!(
                                &req,
                                HostControlRequest::SetDisplayResolution { .. }
                            )
                            .then(|| agent.host_control.display_ticket(&binding));
                            let permissions = if display_ticket.is_some() {
                                agent.connection_permissions(&binding)
                            } else {
                                permissions
                            };
                            let allowed = match capability.as_str() {
                                "desktop.control" => display_ticket.is_none()
                                    || agent.active_capability(&binding).as_deref() == Some("desktop.control"),
                                "device.connect" => permissions.is_some_and(|p| match &req {
                                    HostControlRequest::GetState
                                    | HostControlRequest::ListDisplayModes { .. } => {
                                        p.desktop || p.screenshot
                                    }
                                    HostControlRequest::GetPeripherals => {
                                        p.desktop || p.screenshot || p.audio || p.camera
                                    }
                                    HostControlRequest::SetDisplayResolution { .. }
                                    | HostControlRequest::SetPrivacyScreen { .. }
                                    | HostControlRequest::SetMonitorOff { .. }
                                    | HostControlRequest::SetVirtualDisplays { .. }
                                    | HostControlRequest::SetAutoLockOnDisconnect { .. }
                                    | HostControlRequest::EnhancePrivacy => p.desktop,
                                    HostControlRequest::SetHostSpeakerMute { .. } => {
                                        p.desktop || p.audio
                                    }
                                    HostControlRequest::SetHostInputBlocked { .. } => {
                                        p.desktop && (p.keyboard || p.mouse)
                                    }
                                    HostControlRequest::SystemAction { action } => {
                                        p.allows_system_action(*action)
                                    }
                                }),
                                _ => false,
                            };
                            if !allowed {
                                ToolFailure::PermissionDenied.encode()
                            } else {
                                // 为高影响主机操作推送右下角 5 秒自动消退敏感提示，帮助被控端实时知晓控制行为。
                                match &req {
                                    HostControlRequest::SetDisplayResolution {
                                        width,
                                        height,
                                        ..
                                    } => {
                                        let target = format!("{width}x{height}");
                                        agent.notify_sensitive_operation(
                                            &binding,
                                            "display_resolution",
                                            "medium",
                                            Some(&target),
                                            2,
                                        );
                                    }
                                    HostControlRequest::SetHostSpeakerMute { muted } => {
                                        let target = if *muted { "mute" } else { "unmute" };
                                        agent.notify_sensitive_operation(
                                            &binding,
                                            "host_audio_mute",
                                            "medium",
                                            Some(target),
                                            2,
                                        );
                                    }
                                    HostControlRequest::SetHostInputBlocked { blocked } => {
                                        if *blocked {
                                            agent.notify_sensitive_operation(
                                                &binding,
                                                "host_input_block",
                                                "high",
                                                None,
                                                3,
                                            );
                                        }
                                    }
                                    HostControlRequest::SetPrivacyScreen { enabled } => {
                                        if *enabled {
                                            agent.notify_sensitive_operation(
                                                &binding,
                                                "privacy_screen",
                                                "high",
                                                None,
                                                3,
                                            );
                                        }
                                    }
                                    HostControlRequest::SetMonitorOff { off } => {
                                        if *off {
                                            agent.notify_sensitive_operation(
                                                &binding,
                                                "display_power",
                                                "high",
                                                None,
                                                3,
                                            );
                                        }
                                    }
                                    HostControlRequest::SetVirtualDisplays { enabled, count } => {
                                        let target = if *enabled {
                                            format!("{count}")
                                        } else {
                                            "0".to_owned()
                                        };
                                        agent.notify_sensitive_operation(
                                            &binding,
                                            "virtual_display",
                                            "medium",
                                            Some(&target),
                                            2,
                                        );
                                    }
                                    HostControlRequest::SetAutoLockOnDisconnect { enabled } => {
                                        if *enabled {
                                            agent.notify_sensitive_operation(
                                                &binding,
                                                "auto_lock",
                                                "medium",
                                                None,
                                                2,
                                            );
                                        }
                                    }
                                    HostControlRequest::EnhancePrivacy => {
                                        agent.notify_sensitive_operation(
                                            &binding,
                                            "privacy_boost",
                                            "high",
                                            None,
                                            3,
                                        );
                                    }
                                    HostControlRequest::SystemAction { action } => {
                                        let (severity, label) = match action {
                                            HostSystemAction::LockScreen => ("high", "lock_screen"),
                                            HostSystemAction::CtrlAltDel => {
                                                ("high", "ctrl_alt_del")
                                            }
                                            HostSystemAction::SignOut => ("high", "sign_out"),
                                            HostSystemAction::Sleep => ("high", "sleep"),
                                            HostSystemAction::Restart => ("high", "restart"),
                                            HostSystemAction::Shutdown => ("high", "shutdown"),
                                            HostSystemAction::TaskManager => {
                                                ("medium", "task_manager")
                                            }
                                            HostSystemAction::OpenDisplaySettings => {
                                                ("medium", "display_settings")
                                            }
                                            HostSystemAction::OpenSoundSettings => {
                                                ("medium", "sound_settings")
                                            }
                                        };
                                        agent.notify_sensitive_operation(
                                            &binding,
                                            "system_action",
                                            severity,
                                            Some(label),
                                            2,
                                        );
                                    }
                                    HostControlRequest::GetState
                                    | HostControlRequest::ListDisplayModes { .. }
                                    | HostControlRequest::GetPeripherals => {}
                                }

                                let host_ctl = agent.host_control.clone();
                                let binding_clone = binding.clone();
                                let result = tokio::task::spawn_blocking(move || match req {
                                    HostControlRequest::GetState => HostControlResponse {
                                        ok: true,
                                        message: None,
                                        state: Some({
                                            let started = Instant::now();
                                            let state = host_ctl.state();
                                            crate::desktop_control::append_desktop_stream_diag(
                                                &format!("host status probe_us={}", started.elapsed().as_micros()),
                                            );
                                            state
                                        }),
                                        display_modes: None,
                                        applied_mode: None,
                                        peripherals: None,
                                    },
                                    HostControlRequest::GetPeripherals => HostControlResponse {
                                        ok: true,
                                        message: None,
                                        state: None,
                                        display_modes: None,
                                        applied_mode: None,
                                        peripherals: Some(
                                            crate::remote_host_control::list_host_peripherals(),
                                        ),
                                    },
                                    HostControlRequest::ListDisplayModes { display_index } => {
                                        match list_display_modes(display_index) {
                                            Ok(modes) => HostControlResponse {
                                                ok: true,
                                                message: None,
                                                state: None,
                                                display_modes: Some(modes),
                                                applied_mode: None,
                                                peripherals: None,
                                            },
                                            Err(err) => HostControlResponse {
                                                ok: false,
                                                message: Some(err),
                                                state: None,
                                                display_modes: None,
                                                applied_mode: None,
                                                peripherals: None,
                                            },
                                        }
                                    }
                                    HostControlRequest::SetDisplayResolution {
                                        display_index,
                                        width,
                                        height,
                                        refresh_hz,
                                    } => match host_ctl.set_remote_resolution(
                                        &binding_clone,
                                        display_ticket.expect("resolution request has a ticket"),
                                        display_index,
                                        width,
                                        height,
                                        refresh_hz,
                                    ) {
                                        Ok(applied) => HostControlResponse {
                                            ok: true,
                                            message: None,
                                            state: None,
                                            display_modes: None,
                                            applied_mode: Some(applied),
                                            peripherals: None,
                                        },
                                        Err(err) => HostControlResponse {
                                            ok: false,
                                            message: Some(err),
                                            state: None,
                                            display_modes: None,
                                            applied_mode: None,
                                            peripherals: None,
                                        },
                                    },
                                    HostControlRequest::SetHostSpeakerMute { muted } => {
                                        match host_ctl
                                            .set_speaker_mute_for_binding(&binding_clone, muted)
                                        {
                                            Ok(state) => HostControlResponse {
                                                ok: true,
                                                message: None,
                                                state: Some(state),
                                                display_modes: None,
                                                applied_mode: None,
                                                peripherals: None,
                                            },
                                            Err(err) => HostControlResponse {
                                                ok: false,
                                                message: Some(err),
                                                state: Some(host_ctl.state()),
                                                display_modes: None,
                                                applied_mode: None,
                                                peripherals: None,
                                            },
                                        }
                                    }
                                    HostControlRequest::SetHostInputBlocked { blocked } => {
                                        match host_ctl
                                            .set_input_blocked_for_binding(&binding_clone, blocked)
                                        {
                                            Ok(state) => HostControlResponse {
                                                ok: true,
                                                message: None,
                                                state: Some(state),
                                                display_modes: None,
                                                applied_mode: None,
                                                peripherals: None,
                                            },
                                            Err(err) => HostControlResponse {
                                                ok: false,
                                                message: Some(err),
                                                state: Some(host_ctl.state()),
                                                display_modes: None,
                                                applied_mode: None,
                                                peripherals: None,
                                            },
                                        }
                                    }
                                    HostControlRequest::SetPrivacyScreen { enabled } => {
                                        match host_ctl
                                            .set_privacy_screen_for_binding(&binding_clone, enabled)
                                        {
                                            Ok(state) => HostControlResponse {
                                                ok: true,
                                                message: None,
                                                state: Some(state),
                                                display_modes: None,
                                                applied_mode: None,
                                                peripherals: None,
                                            },
                                            Err(err) => HostControlResponse {
                                                ok: false,
                                                message: Some(err),
                                                state: Some(host_ctl.state()),
                                                display_modes: None,
                                                applied_mode: None,
                                                peripherals: None,
                                            },
                                        }
                                    }
                                    HostControlRequest::SetMonitorOff { off } => {
                                        match host_ctl
                                            .set_monitor_off_for_binding(&binding_clone, off)
                                        {
                                            Ok(state) => HostControlResponse {
                                                ok: true,
                                                message: None,
                                                state: Some(state),
                                                display_modes: None,
                                                applied_mode: None,
                                                peripherals: None,
                                            },
                                            Err(err) => HostControlResponse {
                                                ok: false,
                                                message: Some(err),
                                                state: Some(host_ctl.state()),
                                                display_modes: None,
                                                applied_mode: None,
                                                peripherals: None,
                                            },
                                        }
                                    }
                                    HostControlRequest::SetVirtualDisplays { enabled, count } => {
                                        match host_ctl.set_virtual_displays_for_binding(
                                            &binding_clone,
                                            enabled,
                                            count,
                                        ) {
                                            Ok(state) => HostControlResponse {
                                                ok: true,
                                                message: None,
                                                state: Some(state),
                                                display_modes: None,
                                                applied_mode: None,
                                                peripherals: None,
                                            },
                                            Err(err) => HostControlResponse {
                                                ok: false,
                                                message: Some(err),
                                                state: Some(host_ctl.state()),
                                                display_modes: None,
                                                applied_mode: None,
                                                peripherals: None,
                                            },
                                        }
                                    }
                                    HostControlRequest::SetAutoLockOnDisconnect { enabled } => {
                                        match host_ctl
                                            .set_auto_lock_for_binding(&binding_clone, enabled)
                                        {
                                            Ok(state) => HostControlResponse {
                                                ok: true,
                                                message: None,
                                                state: Some(state),
                                                display_modes: None,
                                                applied_mode: None,
                                                peripherals: None,
                                            },
                                            Err(err) => HostControlResponse {
                                                ok: false,
                                                message: Some(err),
                                                state: Some(host_ctl.state()),
                                                display_modes: None,
                                                applied_mode: None,
                                                peripherals: None,
                                            },
                                        }
                                    }
                                    HostControlRequest::EnhancePrivacy => {
                                        match host_ctl.enhance_privacy_for_binding(&binding_clone) {
                                            Ok((state, warn)) => HostControlResponse {
                                                ok: true,
                                                message: warn,
                                                state: Some(state),
                                                display_modes: None,
                                                applied_mode: None,
                                                peripherals: None,
                                            },
                                            Err(err) => HostControlResponse {
                                                ok: false,
                                                message: Some(err),
                                                state: Some(host_ctl.state()),
                                                display_modes: None,
                                                applied_mode: None,
                                                peripherals: None,
                                            },
                                        }
                                    }
                                    HostControlRequest::SystemAction { action } => {
                                        match execute_system_action(action) {
                                            Ok(msg) => HostControlResponse {
                                                ok: true,
                                                message: Some(msg),
                                                state: None,
                                                display_modes: None,
                                                applied_mode: None,
                                                peripherals: None,
                                            },
                                            Err(err) => HostControlResponse {
                                                ok: false,
                                                message: Some(err),
                                                state: None,
                                                display_modes: None,
                                                applied_mode: None,
                                                peripherals: None,
                                            },
                                        }
                                    }
                                })
                                .await;
                                if agent.active_capability(&binding).is_none() {
                                    ToolFailure::PermissionDenied.encode()
                                } else {
                                    match result {
                                        Ok(resp) => encode_response(&resp)
                                            .unwrap_or_else(|_| ToolFailure::Unsupported.encode()),
                                        Err(err) => encode_response(&HostControlResponse {
                                            ok: false,
                                            message: Some(err.to_string()),
                                            state: None,
                                            display_modes: None,
                                            applied_mode: None,
                                            peripherals: None,
                                        })
                                        .unwrap_or_else(|_| ToolFailure::Unsupported.encode()),
                                    }
                                }
                            }
                        }
                    }
                } else {
                    connection.close();
                    return;
                };
                if connection
                    .send(CtunFrame {
                        kind: CtunStreamKind::Control,
                        binding: binding.clone(),
                        payload,
                    })
                    .await
                    .is_err()
                {
                    connection.close();
                    return;
                }
            }
            CtunStreamKind::DesktopInput => {
                if capability != "desktop.control" && capability != "device.connect" {
                    connection.close();
                    return;
                }
                let event = match crate::ctun::DesktopInputEvent::decode(&frame.payload) {
                    Ok(event) => event,
                    Err(_) => {
                        connection.close();
                        return;
                    }
                };
                if capability == "device.connect"
                    && !permissions.is_some_and(|value| value.allows_input(&event))
                {
                    continue;
                }
                let queued = Instant::now();
                #[cfg(windows)]
                {
                    if input_worker.is_none() {
                        let (agent, link, grant) = (agent.clone(), connection.clone(), binding.clone());
                        let mut timing = InputTiming::default();
                        let Ok(worker) = InputWorker::start(move |(at, event)| {
                            if timing.post(&agent, &link, &grant, at, event) {
                                true
                            } else {
                                link.close();
                                false
                            }
                        }) else {
                            connection.close();
                            return;
                        };
                        input_worker = Some(worker);
                    }
                    // Bound backlog, and never silently discard a button/key release.
                    let Some(worker) = &input_worker else { return };
                    if worker.tx.send((queued, event)).await.is_err() {
                        connection.close();
                        return;
                    }
                }
                #[cfg(not(windows))]
                if !input_timing.post(&agent, &connection, &binding, queued, event) {
                    connection.close();
                    return;
                }
            }
            CtunStreamKind::Media => {
                if !matches!(
                    capability.as_str(),
                    "screen.share" | "desktop.control" | "device.connect"
                ) {
                    connection.close();
                    return;
                }
                let (request, screenshot, jpeg_quality, max_resolution) =
                    match crate::ctun::DisplayCaptureRequest::decode_preview_with_resolution(
                        &frame.payload,
                    ) {
                        Ok(request) => request,
                        Err(_) => {
                            connection.close();
                            return;
                        }
                    };
                if capability == "device.connect"
                    && !permissions.is_some_and(|value| value.allows_capture(screenshot))
                {
                    let _ = connection
                        .send(CtunFrame {
                            kind: frame.kind,
                            binding: binding.clone(),
                            payload: b"permission-denied-v1".to_vec(),
                        })
                        .await;
                    continue;
                }
                let disp = request.display_index;
                let req_q = jpeg_quality.unwrap_or(0);
                let captured = tokio::task::spawn_blocking(move || {
                    if crate::desktop_control::privacy_status().screen_capture
                        != crate::desktop_control::PermissionState::Granted
                    {
                        return (
                            Err(crate::desktop_control::ScreenCaptureError::PermissionDenied),
                            0_u128,
                            0_u128,
                        );
                    }
                    let cap_start = std::time::Instant::now();
                    let captured =
                        match crate::desktop_control::capture_display_frame(request.display_index)
                        {
                            Ok(frame) => frame,
                            Err(err) => return (Err(err), cap_start.elapsed().as_millis(), 0),
                        };
                    let cap_ms = cap_start.elapsed().as_millis();
                    let enc_start = std::time::Instant::now();
                    let encoded = if let Some(quality) = jpeg_quality {
                        crate::desktop_control::jpeg_preview_bounded(
                            captured,
                            quality,
                            max_resolution,
                        )
                    } else {
                        Ok(crate::ctun::MediaFrame {
                            sequence: 0,
                            captured_at_micros: 0,
                            width: captured.width,
                            height: captured.height,
                            stride: captured.stride,
                            pixel_format: 1,
                            pixels: captured.pixels,
                        })
                    };
                    (encoded, cap_ms, enc_start.elapsed().as_millis())
                })
                .await;
                let allowed = agent.active_capability(&binding).is_some_and(|value| {
                    value != "device.connect"
                        || agent
                            .connection_permissions(&binding)
                            .is_some_and(|p| p.allows_capture(screenshot))
                });
                let (cap_ms, enc_ms, capture_err, payload) = if !allowed {
                    (0, 0, "permission_denied", ToolFailure::PermissionDenied.encode())
                } else {
                    match captured {
                        Ok((Ok(mut captured), cap_ms, enc_ms)) => {
                            if screenshot {
                                agent.notify_sensitive_operation(
                                    &binding,
                                    "screen_screenshot",
                                    "high",
                                    None,
                                    10,
                                );
                            }
                            captured.sequence = media_sequence;
                            captured.captured_at_micros =
                                Utc::now().timestamp_micros().max(0) as u64;
                            match captured.encode() {
                                Ok(payload) => (cap_ms, enc_ms, "none", payload),
                                Err(_) => (cap_ms, enc_ms, "encode_frame", ToolFailure::InvalidFrame.encode()),
                            }
                        }
                        Ok((
                            Err(crate::desktop_control::ScreenCaptureError::PermissionDenied),
                            cap_ms,
                            enc_ms,
                        )) => (
                            cap_ms,
                            enc_ms,
                            "screen_permission",
                            ToolFailure::ScreenPermission.encode(),
                        ),
                        Ok((
                            Err(crate::desktop_control::ScreenCaptureError::Unsupported),
                            cap_ms,
                            enc_ms,
                        )) => (cap_ms, enc_ms, "unsupported", ToolFailure::Unsupported.encode()),
                        Ok((
                            Err(crate::desktop_control::ScreenCaptureError::InvalidImage),
                            cap_ms,
                            enc_ms,
                        )) => (cap_ms, enc_ms, "invalid_image", ToolFailure::InvalidFrame.encode()),
                        Ok((Err(_), cap_ms, enc_ms)) => (
                            cap_ms,
                            enc_ms,
                            "display_unavailable",
                            ToolFailure::DisplayUnavailable.encode(),
                        ),
                        Err(_) => (
                            0,
                            0,
                            "blocking_join",
                            ToolFailure::DisplayUnavailable.encode(),
                        ),
                    }
                };
                let payload_len = payload.len();
                let send_start = std::time::Instant::now();
                let send_res = connection
                    .send(CtunFrame {
                        kind: CtunStreamKind::Media,
                        binding: binding.clone(),
                        payload,
                    })
                    .await;
                let send_ms = send_start.elapsed().as_millis();
                // Emit lightweight non-secret diagnostics on initial frame, errors, or slow paths (>300ms).
                if media_sequence == 0
                    || capture_err != "none"
                    || send_res.is_err()
                    || cap_ms + enc_ms + send_ms > 300
                {
                    let send_err = if send_res.is_err() { "send_failed" } else { "none" };
                    crate::desktop_control::append_desktop_stream_diag(&format!(
                        "target media seq={media_sequence} disp={disp} q={req_q} cap_ms={cap_ms} enc_ms={enc_ms} bytes={payload_len} send_ms={send_ms} err={capture_err}:{send_err}"
                    ));
                }
                if send_res.is_err() {
                    return;
                }
                let Some(next_sequence) = media_sequence.checked_add(1) else {
                    connection.close();
                    return;
                };
                media_sequence = next_sequence;
            }
            CtunStreamKind::Clipboard => {
                if capability == "device.connect"
                    && !permissions.is_some_and(|value| value.clipboard)
                {
                    connection.close();
                    return;
                }
                let message = match crate::ctun::ClipboardMessage::decode(&frame.payload) {
                    Ok(message) => message,
                    Err(_) => {
                        connection.close();
                        return;
                    }
                };
                let operation = match (capability.as_str(), message) {
                    ("clipboard.read" | "device.connect", crate::ctun::ClipboardMessage::Read) => {
                        Some(None)
                    }
                    (
                        "clipboard.write" | "device.connect",
                        crate::ctun::ClipboardMessage::Write(text),
                    ) => Some(Some(text)),
                    _ => None,
                };
                let clipboard_kind = operation.as_ref().map(|text| {
                    if text.is_some() {
                        ("clipboard_write", "medium")
                    } else {
                        ("clipboard_read", "high")
                    }
                });
                let result = if let Some(text) = operation {
                    let worker_agent = agent.clone();
                    let worker_binding = binding.clone();
                    tokio::task::spawn_blocking(move || {
                        if !worker_agent
                            .active_capability(&worker_binding)
                            .is_some_and(|value| {
                                value != "device.connect"
                                    || worker_agent
                                        .connection_permissions(&worker_binding)
                                        .is_some_and(|p| p.clipboard)
                            })
                        {
                            return Err("permission denied".to_owned());
                        }
                        match text {
                            Some(text) => crate::clipboard::write_text(&text)
                                .map(|()| crate::ctun::ClipboardMessage::Acknowledged),
                            None => crate::clipboard::read_text()
                                .map(crate::ctun::ClipboardMessage::Text),
                        }
                    })
                    .await
                    .ok()
                } else {
                    Some(Err("permission denied".to_owned()))
                };
                let allowed = agent.active_capability(&binding).is_some_and(|value| {
                    value != "device.connect"
                        || agent
                            .connection_permissions(&binding)
                            .is_some_and(|p| p.clipboard)
                });
                let payload = if !allowed {
                    ToolFailure::PermissionDenied.encode()
                } else {
                    match result {
                        Some(Ok(response)) => {
                            if let Some((kind, severity)) = clipboard_kind {
                                agent.notify_sensitive_operation(
                                    &binding, kind, severity, None, 8,
                                );
                            }
                            response
                                .encode()
                                .unwrap_or_else(|_| ToolFailure::ClipboardTooLarge.encode())
                        }
                        Some(Err(message)) if message.contains("readable text") => {
                            ToolFailure::ClipboardNoText.encode()
                        }
                        Some(Err(message)) if message.contains("65536") => {
                            ToolFailure::ClipboardTooLarge.encode()
                        }
                        Some(Err(message)) if message == "permission denied" => {
                            ToolFailure::PermissionDenied.encode()
                        }
                        _ => ToolFailure::ClipboardUnavailable.encode(),
                    }
                };
                if connection
                    .send(CtunFrame {
                        kind: CtunStreamKind::Clipboard,
                        binding: binding.clone(),
                        payload,
                    })
                    .await
                    .is_err()
                {
                    connection.close();
                    return;
                }
            }
            CtunStreamKind::Usb => {
                if !(capability == "usb.control"
                    || capability == "device.connect" && permissions.is_some_and(|p| p.usb))
                {
                    connection.close();
                    return;
                }
                if !crate::remote_usb::sharing_supported() {
                    // Send Wire::Denied before closing so the remote UI receives an actionable denial.
                    crate::remote_usb::send_denied(&connection, &binding).await;
                    connection.close();
                    return;
                }
                let Some((policy, expires_at)) = agent.usb_authorization(&binding) else {
                    // Grant permits USB, but host USB sharing policy is disabled or has no approved bus IDs.
                    crate::remote_usb::send_denied(&connection, &binding).await;
                    connection.close();
                    return;
                };
                agent.notify_sensitive_operation(&binding, "usb_access", "high", None, 15);
                let host_context = agent.session_identity(&binding).map(
                    |(session_id, requester)| crate::remote_usb::UsbHostContext {
                        session_id,
                        requester,
                    },
                );
                let (_cancel, signal) = watch::channel(false);
                let _ = crate::remote_usb::serve_with_host_context(
                    connection.clone(),
                    binding.clone(),
                    frame,
                    policy,
                    expires_at,
                    signal,
                    host_context,
                )
                .await;
                connection.close();
                return;
            }
            CtunStreamKind::Bulk => {
                connection.close();
                return;
            }
        }

    }
}

fn close_local_endpoint(
    endpoint: &CtunEndpoint,
    relay_endpoint: Option<&CtunEndpoint>,
    runtime: &Mutex<LocalEndpointRuntime>,
) {
    endpoint.close();
    if let Some(relay) = relay_endpoint {
        relay.close();
    }
    if let Ok(mut runtime) = runtime.lock() {
        runtime.stopped = true;
        for connection in runtime.connections.drain(..) {
            connection.close();
        }
    }
}

#[cfg(test)]
mod input_worker_tests {
    use super::InputWorker;
    use std::sync::mpsc;
    use std::time::Duration;

    #[tokio::test]
    async fn blocking_native_input_is_ordered_and_off_the_async_reactor() {
        let (tx, rx) = mpsc::channel();
        let (release, blocked) = mpsc::channel();
        let reactor = std::thread::current().id();
        let worker = InputWorker::start(move |value| {
            assert_ne!(reactor, std::thread::current().id());
            if value == 0 {
                blocked.recv_timeout(Duration::from_secs(2)).unwrap();
            }
            tx.send(value).is_ok()
        }).unwrap();
        worker.tx.send(0).await.unwrap();
        for value in 1..=16 {
            worker.tx.send(value).await.unwrap();
        }
        assert!(worker.tx.try_send(17).is_err());
        release.send(()).unwrap();
        for value in 0..=16 {
            assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), value);
        }
        drop(worker);
        assert!(rx.recv_timeout(Duration::from_secs(2)).is_err());
    }

    #[tokio::test]
    async fn slow_metadata_refresh_does_not_block_the_input_loop() {
        let agent = super::DirectOfferAgent::default();
        let (release, blocked) = tokio::sync::oneshot::channel::<()>();
        let mut metadata = super::PeerMetadata {
            last: Some(serde_json::json!({"name": "previous"})),
            refresh: Some(tokio::spawn(async move {
                blocked.await.unwrap();
                serde_json::json!({"name": "new"})
            })),
        };
        let original = metadata.refresh.as_ref().unwrap().id();
        for _ in 0..3 {
            let info = tokio::time::timeout(Duration::from_millis(100), metadata.read(&agent))
                .await.unwrap().unwrap();
            assert_eq!(info["name"], "previous");
            assert_eq!(metadata.refresh.as_ref().unwrap().id(), original);
        }
        release.send(()).unwrap();
        assert_eq!(metadata.refresh.take().unwrap().await.unwrap()["name"], "new");
    }

    #[tokio::test]
    async fn worker_exit_discards_queued_input() {
        let (tx, rx) = mpsc::channel();
        let worker = InputWorker::start(move |value| {
            tx.send(value).unwrap();
            false
        }).unwrap();
        worker.tx.send(7).await.unwrap();
        worker.tx.closed().await;
        assert!(worker.tx.send(8).await.is_err());
        assert_eq!(rx.into_iter().collect::<Vec<_>>(), vec![7]);
    }
}

#[cfg(test)]
mod tests {
    struct StalledSignalSink;
    impl Sink<Message> for StalledSignalSink {
        type Error = ();
        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), ()>> {
            std::task::Poll::Pending
        }
        fn start_send(self: std::pin::Pin<&mut Self>, _: Message) -> Result<(), ()> {
            unreachable!()
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), ()>> {
            std::task::Poll::Pending
        }
        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), ()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }
    #[tokio::test]
    async fn stalled_signal_write_is_cancelled_by_stop() {
        let (stop, mut stopped) = watch::channel(false);
        let task = tokio::spawn(async move {
            send_signal(
                &mut StalledSignalSink,
                Message::Text("test".into()),
                &mut stopped,
            )
            .await
        });
        tokio::task::yield_now().await;
        stop.send(true).unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(250), task)
            .await
            .unwrap()
            .unwrap()
            .is_err());
    }

    #[tokio::test]
    async fn stalled_signal_write_has_a_fixed_deadline_without_a_stop_event() {
        let (_stop, mut stopped) = watch::channel(false);
        let result = tokio::time::timeout(
            SIGNAL_WRITE_TIMEOUT + Duration::from_secs(1),
            send_signal(
                &mut StalledSignalSink,
                Message::Text("test".into()),
                &mut stopped,
            ),
        )
        .await
        .unwrap();
        assert!(result.is_err());
    }

    #[test]
    fn device_connection_accepted_without_current_runtime_expires_in_background() {
        assert!(tokio::runtime::Handle::try_current().is_err());
        let agent = DirectOfferAgent::default();
        activate_signal_generation(&agent, 1);
        let (tx, mut rx) = mpsc::channel(SIGNAL_QUEUE_CAPACITY);
        agent.inner.lock().unwrap().signal_tx = Some(tx);
        let mut offer: serde_json::Value = serde_json::from_str(&json("device.connect")).unwrap();
        offer["requires_local_confirmation"] = json!(true);
        offer["expires_at"] = json!((Utc::now() + chrono::Duration::seconds(2)).to_rfc3339());
        assert!(agent.handle_signal_json(1, &offer.to_string()).is_none());
        let session = "11111111-1111-1111-1111-111111111111";
        let permissions = ConnectionPermissions {
            desktop: true,
            ssh: true,
            ..Default::default()
        };

        agent
            .decide_device_connection(session, permissions, false)
            .unwrap();
        assert!(tokio::runtime::Handle::try_current().is_err());
        let ack: serde_json::Value = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
        assert_eq!(ack["type"], "direct_offer_ack");
        assert_eq!(ack["direct_session_id"], session);
        assert!(ack["consent_receipt"].as_str().is_some());
        let active = {
            let inner = agent.inner.lock().unwrap();
            assert!(!inner.pending.contains_key(session));
            inner.active.get(session).unwrap().clone()
        };
        assert_eq!(active.permissions, Some(permissions));
        assert!(agent
            .registry
            .authorize(&active.binding, CtunStreamKind::Terminal)
            .is_ok());
        assert!(active
            .media_authorizations
            .iter()
            .all(|token| token.load(Ordering::Acquire)));

        // Read raw state: status()/expire_now() would hide a missing expiry task.
        let deadline = Instant::now() + Duration::from_secs(5);
        while agent.inner.lock().unwrap().active.contains_key(session) {
            assert!(Instant::now() < deadline, "background expiry did not run");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(agent
            .registry
            .authorize(&active.binding, CtunStreamKind::Terminal)
            .is_err());
        assert!(active
            .media_authorizations
            .iter()
            .all(|token| !token.load(Ordering::Acquire)));
    }

    #[tokio::test]
    async fn full_signal_queue_rolls_back_new_device_authorization() {
        let agent = DirectOfferAgent::default();
        activate_signal_generation(&agent, 1);
        let (tx, _rx) = mpsc::channel(SIGNAL_QUEUE_CAPACITY);
        for _ in 0..SIGNAL_QUEUE_CAPACITY {
            tx.try_send("occupied".into()).unwrap();
        }
        agent.inner.lock().unwrap().signal_tx = Some(tx);
        let mut offer: serde_json::Value = serde_json::from_str(&json("device.connect")).unwrap();
        offer["requires_local_confirmation"] = json!(true);
        assert!(agent.handle_signal_json(1, &offer.to_string()).is_none());
        let session = "11111111-1111-1111-1111-111111111111";
        assert!(agent
            .decide_device_connection(session, ConnectionPermissions::default(), false)
            .is_err());
        assert!(agent.status().unwrap().active_connections.is_empty());
    }

    #[tokio::test]
    async fn pregrant_connections_are_capped_reclaimed_and_expire() {
        let (agent, service, client, first, _) = device_router_fixture().await;
        let address = service.candidate().parse().unwrap();
        let mut connections = vec![first];
        for _ in 1..MAX_ENDPOINT_CONNECTIONS {
            connections.push(
                connect_pinned(&client, address, agent.registry())
                    .await
                    .unwrap(),
            );
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while service.runtime.lock().unwrap().connections.len() != MAX_ENDPOINT_CONNECTIONS {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let rejected = connect_pinned(&client, address, agent.registry())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), rejected.closed())
            .await
            .unwrap();
        assert_eq!(
            service.runtime.lock().unwrap().connections.len(),
            MAX_ENDPOINT_CONNECTIONS
        );
        for connection in connections.drain(..8) {
            connection.close();
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while service.runtime.lock().unwrap().connections.len() > MAX_ENDPOINT_CONNECTIONS - 8 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        // Remaining idle clients never supply their grant frame. Their slots
        // must disappear without waiting for the endpoint's five-minute lease.
        tokio::time::timeout(FIRST_FRAME_TIMEOUT + Duration::from_secs(2), async {
            while !service.runtime.lock().unwrap().connections.is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let replacement = connect_pinned(&client, address, agent.registry())
            .await
            .unwrap();
        replacement.close();
        service.stop();
        client.close(0_u32.into(), b"done");
    }

    #[tokio::test]
    #[ignore = "requires the public production rendezvous TLS endpoint"]
    async fn public_rendezvous_tls_handshake_uses_selected_provider() {
        let (mut socket, response) = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            connect_native_rendezvous("wss://aixnn.com/v1/rendezvous/ws"),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response.status().as_u16(), 101);
        socket.close(None).await.unwrap();
    }

    use super::*;
    use crate::{
        ctun::{connect_pinned, pinned_client, GrantAuthorizer},
        ssh_ctun::{request, RemoteSshRequest, RemoteSshResponse},
        ssh_session::{OperationStatus, TerminalAction},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::watch,
    };
    #[test]
    fn power_actions_require_desktop_and_keyboard() {
        use crate::remote_host_control::HostSystemAction::{Restart, Shutdown, Sleep};
        for action in [Sleep, Restart, Shutdown] {
            for tool in ["view", "files", "desktop"] {
                let permissions = permissions_for_requested_tool(Some(tool)).unwrap();
                assert_eq!(permissions.allows_system_action(action), tool == "desktop");
            }
            let keyboard_only = ConnectionPermissions {
                keyboard: true,
                ..Default::default()
            };
            assert!(!keyboard_only.allows_system_action(action));
        }
    }

    #[test]
    fn durable_network_approval_is_scoped_and_revocable() {
        let mut offer: serde_json::Value = serde_json::from_str(&json("device.connect")).unwrap();
        offer["expires_at"] = json!("9999-12-31T23:59:59Z");
        offer["requires_local_confirmation"] = json!(true);
        // 所有 device.connect 工具均应统一支持耐久会话过期时间（含不指定 requested_tool 的情况）。
        assert!(parse_offer(&offer.to_string()).is_ok());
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
            offer["requested_tool"] = json!(tool);
            assert!(parse_offer(&offer.to_string()).is_ok(), "tool {tool}");
        }
        offer["requested_tool"] = json!("proxy");
        let parsed = parse_offer(&offer.to_string()).unwrap();
        let agent = DirectOfferAgent::default();
        activate_signal_generation(&agent, 1);
        let permissions = permissions_for_requested_tool(Some("proxy")).unwrap();
        assert!(permissions.network);
        assert!(!permissions.ssh && !permissions.files && !permissions.desktop);
        agent
            .install_bound_with_permissions(parsed, None, Some(permissions))
            .unwrap();
        let active = agent.inner.lock().unwrap().latest_active().unwrap().clone();
        assert!(agent
            .connection_permissions(&active.binding)
            .unwrap()
            .allows(CtunStreamKind::NetworkProxy));
        agent
            .set_connection_permissions(&active.session_id, ConnectionPermissions::default())
            .unwrap();
        assert!(!agent
            .connection_permissions(&active.binding)
            .unwrap()
            .allows(CtunStreamKind::NetworkProxy));
        offer["requested_tool"] = json!("proxy");
        offer["capability"] = json!("network.proxy");
        assert!(parse_offer(&offer.to_string()).is_err());
    }

    #[test]
    fn finite_code_authorization_is_distinct_from_the_target_confirmation_deadline() {
        let now = Utc::now();
        let expires_at = now + chrono::Duration::hours(2);
        let accept_by = now + chrono::Duration::seconds(30);
        let mut offer: serde_json::Value = serde_json::from_str(&json("device.connect")).unwrap();
        offer["credential_kind"] = json!("one_time_code");
        offer["expires_at"] = json!(expires_at);
        offer["accept_by"] = json!(accept_by);
        let parsed = parse_offer(&offer.to_string()).unwrap();
        assert_eq!(parsed.expires_at, expires_at);
        assert_eq!(parsed.accept_deadline(), accept_by);
        offer["accept_by"] = json!(now - chrono::Duration::seconds(1));
        assert!(parse_offer(&offer.to_string()).is_err());
        offer["accept_by"] = json!(accept_by);
        offer["expires_at"] = json!(now + chrono::Duration::hours(25));
        assert!(parse_offer(&offer.to_string()).is_err());
    }

    fn json(capability: &str) -> String {
        serde_json::json!({"type":"direct_offer","direct_session_id":"11111111-1111-1111-1111-111111111111","access_grant_id":"22222222-2222-2222-2222-222222222222","capability":capability,"nonce":"0123456789abcdef","expires_at":(Utc::now()+chrono::Duration::minutes(1)).to_rfc3339()}).to_string()
    }
    pub(super) async fn device_router_fixture() -> (
        DirectOfferAgent,
        LocalEndpointService,
        quinn::Endpoint,
        CtunConnection,
        GrantBinding,
    ) {
        let agent = DirectOfferAgent::default();
        let mut offer = parse_offer(&json("device.connect")).unwrap();
        offer.requires_local_confirmation = true;
        agent
            .install_bound_with_permissions(offer, None, Some(ConnectionPermissions::default()))
            .unwrap();
        let service = LocalEndpointService::start(
            agent.clone(),
            Arc::new(SshManager::default()),
            "dev".into(),
            vec![],
        )
        .unwrap();
        let cert = rustls::pki_types::CertificateDer::from(
            URL_SAFE_NO_PAD
                .decode(service.certificate_der_b64())
                .unwrap(),
        );
        let client = pinned_client(cert).unwrap();
        let binding = terminal_binding();
        let connection = connect_pinned(
            &client,
            service.candidate().parse().unwrap(),
            agent.registry(),
        )
        .await
        .unwrap();
        (agent, service, client, connection, binding)
    }
    pub(super) async fn router_roundtrip(
        connection: &CtunConnection,
        binding: &GrantBinding,
        kind: CtunStreamKind,
        payload: Vec<u8>,
    ) -> CtunFrame {
        tokio::time::timeout(Duration::from_secs(3), async {
            connection
                .send(CtunFrame {
                    kind,
                    binding: binding.clone(),
                    payload,
                })
                .await
                .unwrap();
            let response = connection.recv_bound(binding).await.unwrap();
            assert_eq!(response.kind, kind);
            response
        })
        .await
        .expect("router must reply without closing or hanging another tool")
    }
    #[tokio::test]
    async fn network_tunnel_requires_permission_and_revocation_closes_the_hub() {
        let (agent, service, client, connection, binding) = device_router_fixture().await;
        let open = serde_json::to_vec(
            &json!({"type":"open", "flow_id":"test", "seq":0, "host":"127.0.0.1", "port":80}),
        )
        .unwrap();
        // An initiator can advertise the candidate kind before target consent.
        // Its own registry must not determine what the target accepts.
        let client_registry = Arc::new(GrantRegistry::default());
        client_registry.allow_scoped(binding.clone(), scope("device.connect").unwrap());
        let unapproved = connect_pinned(
            &client,
            service.candidate().parse().unwrap(),
            client_registry,
        )
        .await
        .unwrap();
        unapproved
            .send(CtunFrame {
                kind: CtunStreamKind::NetworkProxy,
                binding: binding.clone(),
                payload: open.clone(),
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), unapproved.closed())
            .await
            .expect("the target must reject the unapproved stream");
        let session = agent
            .inner
            .lock()
            .unwrap()
            .latest_active()
            .unwrap()
            .session_id
            .clone();
        agent
            .set_connection_permissions(
                &session,
                ConnectionPermissions {
                    network: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let response =
            router_roundtrip(&connection, &binding, CtunStreamKind::NetworkProxy, open).await;
        // The proxy hub handled the request and denied loopback egress by policy.
        let response: serde_json::Value = serde_json::from_slice(&response.payload).unwrap();
        assert_eq!(response["type"], "denied");
        agent
            .set_connection_permissions(&session, ConnectionPermissions::default())
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), connection.closed())
            .await
            .expect("revocation must close an established hub");
        client.close(0_u32.into(), b"done");
        service.stop();
    }

    #[tokio::test]
    async fn connection_registry_requires_each_dedicated_hub_permission() {
        let agent = DirectOfferAgent::default();
        let mut offer = parse_offer(&json("device.connect")).unwrap();
        offer.requires_local_confirmation = true;
        let session = offer.direct_session_id.clone();
        let legacy: ConnectionPermissions = serde_json::from_value(json!({
            "desktop": false,
            "clipboard": false,
            "files": false,
            "ssh": false
        }))
        .unwrap();
        agent
            .install_bound_with_permissions(offer, None, Some(legacy))
            .unwrap();
        let binding = terminal_binding();
        for flags in 0..8 {
            let permissions = ConnectionPermissions {
                forward: flags & 1 != 0,
                usb: flags & 2 != 0,
                network: flags & 4 != 0,
                ..legacy
            };
            if flags == 0 {
                assert_eq!(permissions, legacy);
            } else {
                agent
                    .set_connection_permissions(&session, permissions)
                    .unwrap();
            }
            for (kind, allowed) in [
                (CtunStreamKind::TcpForward, permissions.forward),
                (CtunStreamKind::Usb, permissions.usb),
                (CtunStreamKind::NetworkProxy, permissions.network),
                (CtunStreamKind::Control, true),
            ] {
                assert_eq!(agent.registry.authorize(&binding, kind).is_ok(), allowed);
            }
        }
        let ssh = permissions_for_requested_tool(Some("terminal")).unwrap();
        agent.set_connection_permissions(&session, ssh).unwrap();
        for kind in [
            CtunStreamKind::TcpForward,
            CtunStreamKind::Usb,
            CtunStreamKind::NetworkProxy,
        ] {
            assert!(agent.registry.authorize(&binding, kind).is_err());
        }
        assert!(ssh.allows(CtunStreamKind::Terminal));
    }

    #[tokio::test]
    async fn forward_destination_inventory_requires_forward_permission() {
        let (agent, service, client, connection, binding) = device_router_fixture().await;
        let request = b"forward-destinations-v1";
        let denied = router_roundtrip(
            &connection,
            &binding,
            CtunStreamKind::Control,
            request.to_vec(),
        )
        .await;
        assert_eq!(
            ToolFailure::decode(&denied.payload),
            Some(ToolFailure::PermissionDenied)
        );
        agent
            .set_connection_permissions(
                binding.session_grant_id.strip_prefix("direct:").unwrap(),
                ConnectionPermissions {
                    forward: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let allowed = router_roundtrip(
            &connection,
            &binding,
            CtunStreamKind::Control,
            request.to_vec(),
        )
        .await;
        let labels: Vec<String> = serde_json::from_slice(&allowed.payload).unwrap();
        assert!(labels.is_empty());
        client.close(0_u32.into(), b"done");
        service.stop();
    }

    #[test]
    fn legacy_access_grant_deserializes_with_its_original_capabilities() {
        use crate::domain::{AccessGrant, Capability};

        let grant: AccessGrant = serde_json::from_value(serde_json::json!({
            "id": "old-grant",
            "issuer": "old-owner",
            "subject": "old-member",
            "device": "AX-old-device",
            "capabilities": ["terminal", "file_transfer", "view_status"],
            "requires_local_confirmation": true,
            "expires_at": null,
            "max_uses": null,
            "uses": 0,
            "revoked": false
        }))
        .unwrap();
        assert_eq!(
            grant.capabilities,
            [
                Capability::Terminal,
                Capability::FileTransfer,
                Capability::ViewStatus
            ]
        );
        assert!(grant.requires_local_confirmation);
        assert!(grant.starts_at.is_none());
    }

    #[test]
    fn narrow_offers_preserve_the_six_minute_limit() {
        let mut offer: serde_json::Value = serde_json::from_str(&json("ssh.terminal")).unwrap();
        offer["expires_at"] = json!((Utc::now() + chrono::Duration::seconds(359)).to_rfc3339());
        assert!(parse_offer(&offer.to_string()).is_ok());
        offer["expires_at"] = json!((Utc::now() + chrono::Duration::seconds(361)).to_rfc3339());
        assert!(parse_offer(&offer.to_string()).is_err());
    }

    #[test]
    fn retired_agent_mesh_capabilities_are_rejected_before_local_consent() {
        let agent = DirectOfferAgent::default();
        activate_signal_generation(&agent, 1);
        for capability in ["device.summary.read", "file.read", "file.create_no_clobber"] {
            let mut offer: serde_json::Value = serde_json::from_str(&json(capability)).unwrap();
            offer["requires_local_confirmation"] = json!(true);
            let offer = offer.to_string();
            assert!(parse_offer(&offer).is_err());
            assert!(agent.install_json(&offer).is_err());
            assert!(agent.handle_signal_json(1, &offer).is_none());
            assert!(!agent.has_pending_or_active_session());
        }
    }

    #[tokio::test]
    async fn pending_consent_and_zombie_active_session_liveness() {
        let agent = DirectOfferAgent::default();
        activate_signal_generation(&agent, 1);
        let (signal_tx, _replies) = tokio::sync::mpsc::channel(8);
        agent.inner.lock().unwrap().signal_tx = Some(signal_tx);
        let session_id = "11111111-1111-1111-1111-111111111111";
        let mut offer: serde_json::Value = serde_json::from_str(&json("ssh.terminal")).unwrap();
        offer["requires_local_confirmation"] = json!(true);
        let offer = offer.to_string();
        assert!(!agent.has_pending_consent());
        assert!(!agent.has_pending_or_active_session());

        // Pending invitation triggers both has_pending_consent and has_pending_or_active_session.
        assert!(agent.handle_signal_json(1, &offer).is_none());
        assert!(agent.has_pending_consent());
        assert!(agent.has_pending_or_active_session());

        // Accepting moves it out of pending into active (not yet ever_connected).
        agent.decide_pending_offer(session_id, true).unwrap();
        assert!(!agent.has_pending_consent());
        assert!(agent.has_pending_or_active_session());

        // Simulate a peer that connected earlier (`ever_connected = true`) whose
        // QUIC handle has since been cleaned up from `self.connections`.
        {
            let mut inner = agent.inner.lock().unwrap();
            let active = inner.active.get_mut(session_id).unwrap();
            active.ever_connected = true;
        }
        assert!(!agent.has_pending_consent());
        assert!(!agent.has_pending_or_active_session());
    }

    #[tokio::test]
    async fn device_router_denied_and_typed_errors_preserve_control_channel() {
        let (agent, service, client, connection, binding) = device_router_fixture().await;
        let file_request = crate::device_files::FileRequest {
            request_id: "cancel-missing".into(),
            action: crate::device_files::FileAction::Cancel {
                task_id: "nonexistent-task".into(),
            },
        };
        let mut file_payload = crate::device_files::PREFIX.to_vec();
        file_payload.extend(serde_json::to_vec(&file_request).unwrap());
        let terminal_request = crate::interactive_terminal::RemoteTerminalRequest {
            request_id: "read-missing".into(),
            operation: crate::interactive_terminal::TerminalOperation::Read {
                terminal_id: "nonexistent-terminal".into(),
                cursor: 0,
            },
        };
        let mut terminal_payload = crate::interactive_terminal::PREFIX.to_vec();
        terminal_payload.extend(serde_json::to_vec(&terminal_request).unwrap());
        for (kind, payload) in [
            (CtunStreamKind::Sftp, file_payload.clone()),
            (CtunStreamKind::Terminal, terminal_payload.clone()),
            (
                CtunStreamKind::Clipboard,
                crate::ctun::ClipboardMessage::Read.encode().unwrap(),
            ),
        ] {
            let denied = router_roundtrip(&connection, &binding, kind, payload).await;
            assert!(
                crate::tool_response::check(&denied.payload).is_err(),
                "{kind:?} must be denied by its local permission"
            );
            assert!(
                router_roundtrip(&connection, &binding, CtunStreamKind::Control, vec![])
                    .await
                    .payload
                    .is_empty()
            );
        }
        agent
            .set_connection_permissions(
                "11111111-1111-1111-1111-111111111111",
                ConnectionPermissions {
                    files: true,
                    ssh: true,
                    ..Default::default()
                },
            )
            .unwrap();
        // Missing task cancellation is idempotent and performs no filesystem writes.
        for _ in 0..2 {
            let response = router_roundtrip(
                &connection,
                &binding,
                CtunStreamKind::Sftp,
                file_payload.clone(),
            )
            .await;
            let response: crate::device_files::FileResponse = serde_json::from_slice(
                response
                    .payload
                    .strip_prefix(crate::device_files::PREFIX)
                    .unwrap(),
            )
            .unwrap();
            assert!(response.error.is_none());
            assert!(response.task.is_none());
        }
        let response = router_roundtrip(
            &connection,
            &binding,
            CtunStreamKind::Terminal,
            terminal_payload,
        )
        .await;
        let response: crate::interactive_terminal::RemoteTerminalResponse = serde_json::from_slice(
            response
                .payload
                .strip_prefix(crate::interactive_terminal::PREFIX)
                .unwrap(),
        )
        .unwrap();
        assert!(
            response.closed
                && response
                    .message
                    .as_deref()
                    .is_some_and(|message| message.contains("not found"))
        );
        assert!(
            router_roundtrip(&connection, &binding, CtunStreamKind::Control, vec![])
                .await
                .payload
                .is_empty()
        );
        connection.close();
        client.close(0_u32.into(), b"done");
        service.stop();
    }
    #[tokio::test]
    async fn device_router_has_one_binding_owner_and_reconnects_after_cleanup() {
        let (agent, service, client, first, binding) = device_router_fixture().await;
        router_roundtrip(&first, &binding, CtunStreamKind::Control, vec![]).await;
        let second = connect_pinned(
            &client,
            service.candidate().parse().unwrap(),
            agent.registry(),
        )
        .await
        .unwrap();
        second
            .send(CtunFrame {
                kind: CtunStreamKind::Control,
                binding: binding.clone(),
                payload: vec![],
            })
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(3), second.recv())
                .await
                .unwrap()
                .is_err(),
            "concurrent connection must not own the same binding"
        );
        assert_eq!(
            agent
                .connections
                .lock()
                .unwrap()
                .get(&binding)
                .unwrap()
                .len(),
            1
        );
        // Rejection of a new contender must not tear down the existing owner.
        router_roundtrip(&first, &binding, CtunStreamKind::Control, vec![]).await;
        first.close();
        tokio::time::timeout(Duration::from_secs(3), async {
            while agent.connections.lock().unwrap().contains_key(&binding) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("old owner cleanup must remove the binding");
        let third = connect_pinned(
            &client,
            service.candidate().parse().unwrap(),
            agent.registry(),
        )
        .await
        .unwrap();
        router_roundtrip(&third, &binding, CtunStreamKind::Control, vec![]).await;
        assert_eq!(
            agent
                .connections
                .lock()
                .unwrap()
                .get(&binding)
                .unwrap()
                .len(),
            1
        );
        third.close();
        client.close(0_u32.into(), b"done");
        service.stop();
    }
    #[tokio::test]
    async fn disconnected_transport_clears_active_connection_status_until_reconnect() {
        let (agent, service, client, first, binding) = device_router_fixture().await;
        router_roundtrip(&first, &binding, CtunStreamKind::Control, vec![]).await;
        let connected = agent.status().unwrap();
        assert_eq!(connected.active_connections.len(), 1);
        assert!(connected.active_direct_session.is_some());
        first.close();
        tokio::time::timeout(Duration::from_secs(3), async {
            while agent.connections.lock().unwrap().contains_key(&binding) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("closed connection cleanup must remove the binding");
        let disconnected = agent.status().unwrap();
        assert!(disconnected.active_connections.is_empty());
        assert!(disconnected.active_direct_session.is_none());
        let second = connect_pinned(
            &client,
            service.candidate().parse().unwrap(),
            agent.registry(),
        )
        .await
        .unwrap();
        router_roundtrip(&second, &binding, CtunStreamKind::Control, vec![]).await;
        assert_eq!(agent.status().unwrap().active_connections.len(), 1);
        second.close();
        client.close(0_u32.into(), b"done");
        service.stop();
    }
    #[tokio::test]
    async fn audio_router_permission_is_independent_and_errors_keep_control_alive() {
        let (agent, service, client, connection, binding) = device_router_fixture().await;
        let session_id = "11111111-1111-1111-1111-111111111111";
        let legacy: ConnectionPermissions =
            serde_json::from_str(r#"{"desktop":true,"clipboard":false,"files":false,"ssh":false}"#)
                .unwrap();
        assert!(
            !legacy.audio,
            "legacy permission data must never opt in to audio"
        );
        agent
            .set_connection_permissions(session_id, legacy)
            .unwrap();
        let payload = |operation| {
            let mut payload = crate::remote_audio::PREFIX.to_vec();
            payload.extend(
                serde_json::to_vec(&crate::remote_audio::AudioRequest {
                    source: crate::remote_audio::AudioSource::System,
                    request_id: "audio-router".into(),
                    operation,
                })
                .unwrap(),
            );
            payload
        };
        // Desktop viewing alone cannot start system capture; no native backend runs.
        let denied = router_roundtrip(
            &connection,
            &binding,
            CtunStreamKind::Media,
            payload(crate::remote_audio::AudioOperation::Start {
                audio_id: "router-audio".into(),
            }),
        )
        .await;
        assert!(crate::tool_response::check(&denied.payload).is_err());
        assert!(
            router_roundtrip(&connection, &binding, CtunStreamKind::Control, vec![])
                .await
                .payload
                .is_empty()
        );
        agent
            .set_connection_permissions(
                session_id,
                ConnectionPermissions {
                    audio: true,
                    ..Default::default()
                },
            )
            .unwrap();
        // Conversely audio permission cannot capture a screen through Media.
        let denied = router_roundtrip(
            &connection,
            &binding,
            CtunStreamKind::Media,
            crate::ctun::DisplayCaptureRequest { display_index: 0 }
                .encode_operation(false)
                .unwrap(),
        )
        .await;
        assert!(crate::tool_response::check(&denied.payload).is_err());
        let response = router_roundtrip(
            &connection,
            &binding,
            CtunStreamKind::Media,
            payload(crate::remote_audio::AudioOperation::Read {
                audio_id: "router-audio".into(),
            }),
        )
        .await;
        let response: crate::remote_audio::AudioResponse = serde_json::from_slice(
            response
                .payload
                .strip_prefix(crate::remote_audio::PREFIX)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(response.state, crate::remote_audio::AudioState::Error);
        assert!(response.samples.is_empty());
        for _ in 0..2 {
            let response = router_roundtrip(
                &connection,
                &binding,
                CtunStreamKind::Media,
                payload(crate::remote_audio::AudioOperation::Stop {
                    audio_id: "router-audio".into(),
                }),
            )
            .await;
            let response: crate::remote_audio::AudioResponse = serde_json::from_slice(
                response
                    .payload
                    .strip_prefix(crate::remote_audio::PREFIX)
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(response.state, crate::remote_audio::AudioState::Stopped);
        }
        assert!(
            router_roundtrip(&connection, &binding, CtunStreamKind::Control, vec![])
                .await
                .payload
                .is_empty()
        );
        agent
            .set_connection_permissions(session_id, ConnectionPermissions::default())
            .unwrap();
        let denied = router_roundtrip(
            &connection,
            &binding,
            CtunStreamKind::Media,
            payload(crate::remote_audio::AudioOperation::Read {
                audio_id: "router-audio".into(),
            }),
        )
        .await;
        assert!(crate::tool_response::check(&denied.payload).is_err());
        assert!(
            router_roundtrip(&connection, &binding, CtunStreamKind::Control, vec![])
                .await
                .payload
                .is_empty()
        );
        connection.close();
        client.close(0_u32.into(), b"done");
        service.stop();
    }
    #[tokio::test]
    async fn independent_grants_serve_collaboration_and_revoke_without_cross_session_cleanup() {
        let (agent, service, client, first, first_binding) = device_router_fixture().await;
        let first_id = "11111111-1111-1111-1111-111111111111";
        let second_id = "33333333-3333-3333-3333-333333333333";
        let permissions = ConnectionPermissions {
            collaboration: true,
            mouse: true,
            ..Default::default()
        };
        agent
            .set_connection_permissions(first_id, permissions)
            .unwrap();
        let mut offer = parse_offer(&json("device.connect")).unwrap();
        offer.direct_session_id = second_id.into();
        offer.access_grant_id = "44444444-4444-4444-4444-444444444444".into();
        offer.nonce = "fedcba9876543210".into();
        offer.requires_local_confirmation = true;
        let second_binding = GrantBinding {
            session_grant_id: format!("direct:{second_id}"),
            access_grant_id: offer.access_grant_id.clone(),
            nonce: offer.nonce.clone(),
        };
        agent
            .install_bound_with_permissions(offer, None, Some(permissions))
            .unwrap();
        assert_eq!(agent.status().unwrap().active_connections.len(), 2);
        let second = connect_pinned(
            &client,
            service.candidate().parse().unwrap(),
            agent.registry(),
        )
        .await
        .unwrap();
        let request = |id: &str, operation| crate::remote_collaboration::Request {
            request_id: "request".into(),
            collaboration_id: id.into(),
            display_index: 0,
            operation,
        };
        crate::remote_collaboration::request(
            &first,
            first_binding.clone(),
            request("first-room", crate::remote_collaboration::Operation::Join),
        )
        .await
        .unwrap();
        let shared = crate::remote_collaboration::request(
            &second,
            second_binding.clone(),
            request("second-room", crate::remote_collaboration::Operation::Join),
        )
        .await
        .unwrap();
        assert_eq!(
            shared.participants.len(),
            2,
            "two independently authenticated live CTUN peers see the same room"
        );
        let second_token = agent.media_authorization(&second_binding, 5).unwrap().0;
        agent
            .set_connection_permissions(
                first_id,
                ConnectionPermissions {
                    collaboration: false,
                    ..permissions
                },
            )
            .unwrap();
        assert!(second_token.load(Ordering::Acquire));
        let isolated = crate::remote_collaboration::request(
            &second,
            second_binding.clone(),
            request("second-room", crate::remote_collaboration::Operation::Poll),
        )
        .await
        .unwrap();
        assert_eq!(isolated.participants.len(), 1);
        assert!(crate::remote_collaboration::request(
            &first,
            first_binding.clone(),
            request("first-room", crate::remote_collaboration::Operation::Poll)
        )
        .await
        .is_err());
        router_roundtrip(&first, &first_binding, CtunStreamKind::Control, vec![]).await;
        agent.revoke_connection(first_id).unwrap();
        assert!(agent.active_capability(&first_binding).is_none());
        assert!(agent.active_capability(&second_binding).is_some());
        assert_eq!(agent.status().unwrap().active_connections.len(), 1);
        router_roundtrip(&second, &second_binding, CtunStreamKind::Control, vec![]).await;
        agent.revoke_access_grant("44444444-4444-4444-4444-444444444444");
        assert!(agent.status().unwrap().active_connections.is_empty());
        assert!(!second_token.load(Ordering::Acquire));
        client.close(0_u32.into(), b"done");
        service.stop();
    }

    #[tokio::test]
    async fn active_registry_is_bounded_and_expiry_is_per_session() {
        let agent = DirectOfferAgent::default();
        let mut bindings = Vec::new();
        for index in 0..9 {
            let mut offer = parse_offer(&json("ssh.terminal")).unwrap();
            offer.direct_session_id = format!("{index:08}-1111-1111-1111-111111111111");
            offer.access_grant_id = format!("{index:08}-2222-2222-2222-222222222222");
            let binding = GrantBinding {
                session_grant_id: format!("direct:{}", offer.direct_session_id),
                access_grant_id: offer.access_grant_id.clone(),
                nonce: offer.nonce.clone(),
            };
            let result = agent.install_bound(offer, None);
            if index < 8 {
                result.unwrap();
                bindings.push(binding);
            } else {
                assert!(result.is_err());
            }
        }
        assert_eq!(agent.status().unwrap().active_connections.len(), 8);
        agent
            .inner
            .lock()
            .unwrap()
            .active
            .values_mut()
            .find(|a| a.binding == bindings[0])
            .unwrap()
            .expires_at = Utc::now() - chrono::Duration::seconds(1);
        agent.expire_now().unwrap();
        assert!(agent.active_capability(&bindings[0]).is_none());
        assert!(agent.active_capability(&bindings[1]).is_some());
        agent.stop().unwrap();
        assert!(agent.status().unwrap().active_connections.is_empty());
        for binding in bindings {
            assert!(agent
                .registry
                .authorize(&binding, CtunStreamKind::Terminal)
                .is_err());
        }
    }

    #[tokio::test]
    async fn desktop_offer_requires_explicit_endpoint_consent() {
        let agent = DirectOfferAgent::default();
        assert!(agent.install_json(&json("screen.share")).is_err());
        agent.set_desktop_consent(true).unwrap();
        agent.install_json(&json("screen.share")).unwrap();
        assert_eq!(
            agent.status().unwrap().capability.as_deref(),
            Some("screen.share")
        );
        agent.set_desktop_consent(false).unwrap();
        assert!(agent.status().unwrap().active_direct_session.is_none());
    }
    #[tokio::test]
    async fn clipboard_offer_requires_explicit_endpoint_consent() {
        let agent = DirectOfferAgent::default();
        assert!(agent.install_json(&json("clipboard.read")).is_err());
        agent.set_clipboard_consent(true).unwrap();
        agent.install_json(&json("clipboard.read")).unwrap();
        assert_eq!(
            agent.status().unwrap().capability.as_deref(),
            Some("clipboard.read")
        );
        agent.set_clipboard_consent(false).unwrap();
        assert!(agent.status().unwrap().active_direct_session.is_none());
    }
    #[tokio::test]
    async fn offer_installs_exact_scoped_binding_and_stop_revokes_it() {
        let agent = DirectOfferAgent::default();
        agent.install_json(&json("port.forward")).unwrap();
        let status = agent.status().unwrap();
        let binding = GrantBinding {
            session_grant_id: format!("direct:{}", status.active_direct_session.unwrap()),
            access_grant_id: "22222222-2222-2222-2222-222222222222".into(),
            nonce: "0123456789abcdef".into(),
        };
        assert!(agent
            .registry
            .authorize(&binding, CtunStreamKind::TcpForward)
            .is_ok());
        assert!(agent
            .registry
            .authorize(&binding, CtunStreamKind::Terminal)
            .is_err());
        agent.handle_json("{\"type\":\"direct_revoke\",\"direct_session_id\":\"11111111-1111-1111-1111-111111111111\"}");
        assert!(agent
            .registry
            .authorize(&binding, CtunStreamKind::TcpForward)
            .is_err());
        // Unknown/malformed revocations cannot revoke a different offer.
        agent.handle_json("{\"type\":\"direct_revoke\",\"direct_session_id\":\"bad\"}");
        agent.stop().unwrap();
    }

    #[tokio::test]
    async fn unattended_offer_is_rejected_until_policy_is_enabled() {
        let agent = DirectOfferAgent::default();
        activate_signal_generation(&agent, 1);
        agent.set_unattended_access_enabled(false).unwrap();
        let rejected = agent.handle_signal_json(1, &json("ssh.terminal"));
        assert!(rejected.is_some_and(|message| message.contains("direct_offer_reject")));
        assert!(agent.status().unwrap().active_direct_session.is_none());
        agent.set_unattended_access_enabled(true).unwrap();
        assert!(agent.handle_signal_json(1, &json("ssh.terminal")).is_some());
        assert_eq!(
            agent.status().unwrap().active_direct_session.as_deref(),
            Some("11111111-1111-1111-1111-111111111111")
        );
        agent.set_unattended_access_enabled(false).unwrap();
        assert!(agent.status().unwrap().active_direct_session.is_none());
    }
    fn activate_signal_generation(agent: &DirectOfferAgent, signal_generation: u64) {
        let mut inner = agent.inner.lock().unwrap();
        inner.running = true;
        inner.signal_ready = true;
        inner.signal_generation = signal_generation;
        inner.last_signal_at = Some(Instant::now());
        inner.install_proof = Some("test-install-proof-for-consent-receipt".into());
        inner.unattended_access_enabled = true;
    }
    #[test]
    fn screen_view_screenshot_mouse_and_keyboard_are_independent() {
        let view = ConnectionPermissions {
            desktop: true,
            ..Default::default()
        };
        let mouse = crate::ctun::DesktopInputEvent::PointerMove {
            sequence: 1,
            x: 0,
            y: 0,
        };
        let key = crate::ctun::DesktopInputEvent::Key {
            sequence: 2,
            key_code: 4,
            down: true,
        };
        assert!(view.allows_capture(false));
        assert!(!view.allows_capture(true));
        assert!(!view.allows_input(&mouse));
        assert!(!view.allows_input(&key));
        let keyboard = ConnectionPermissions {
            keyboard: true,
            ..Default::default()
        };
        assert!(!keyboard.allows_input(&mouse));
        assert!(keyboard.allows_input(&key));
        let mouse_only = ConnectionPermissions {
            mouse: true,
            ..Default::default()
        };
        assert!(mouse_only.allows_input(&mouse));
        assert!(!mouse_only.allows_input(&key));
        let screenshot = ConnectionPermissions {
            screenshot: true,
            ..Default::default()
        };
        assert!(screenshot.allows_capture(true));
        assert!(!screenshot.allows_capture(false));
        let legacy: ConnectionPermissions =
            serde_json::from_str(r#"{"desktop":true,"clipboard":false,"files":false,"ssh":false}"#)
                .unwrap();
        assert!(!legacy.mouse && !legacy.keyboard && !legacy.screenshot);
    }
    #[tokio::test]
    async fn combined_connection_needs_target_permissions_and_revokes_only_selected_tools() {
        let agent = DirectOfferAgent::default();
        let mut offer = parse_offer(&json("device.connect")).unwrap();
        assert!(agent.install_bound(offer.clone(), None).is_err());
        let permissions = ConnectionPermissions {
            desktop: true,
            clipboard: false,
            files: true,
            ssh: false,
            mouse: true,
            keyboard: true,
            screenshot: false,
            audio: false,
            ..Default::default()
        };
        assert!(agent
            .install_bound_with_permissions(offer.clone(), None, Some(permissions))
            .is_err());
        offer.requires_local_confirmation = true;
        agent
            .install_bound_with_permissions(offer, None, Some(permissions))
            .unwrap();
        let active = agent
            .inner
            .lock()
            .unwrap()
            .latest_active()
            .cloned()
            .unwrap();
        assert_eq!(
            agent.connection_permissions(&active.binding),
            Some(permissions)
        );
        assert!(!permissions.allows(CtunStreamKind::Terminal));
        assert!(!permissions.allows(CtunStreamKind::Clipboard));
        assert!(!permissions.allows(CtunStreamKind::NetworkProxy));
        assert!(permissions.allows(CtunStreamKind::Sftp));
        assert!(permissions.allows(CtunStreamKind::Media));
        let reduced = ConnectionPermissions {
            desktop: false,
            files: false,
            ..permissions
        };
        agent
            .set_connection_permissions(&active.session_id, reduced)
            .unwrap();
        assert_eq!(agent.connection_permissions(&active.binding), Some(reduced));
        assert!(!reduced.allows(CtunStreamKind::Sftp));
        assert!(!reduced.allows(CtunStreamKind::Media));
        assert!(agent
            .set_connection_permissions("another-session", permissions)
            .is_err());
        assert!(agent.active_capability(&active.binding).is_some());
        agent.revoke_current_binding().unwrap();
        assert!(agent.connection_permissions(&active.binding).is_none());
    }
    #[tokio::test]
    async fn connection_method_policy_rejects_pending_and_active_access_without_a_second_auth_path()
    {
        let agent = DirectOfferAgent::default();
        activate_signal_generation(&agent, 1);
        let (tx, mut rx) = mpsc::channel(SIGNAL_QUEUE_CAPACITY);
        agent.inner.lock().unwrap().signal_tx = Some(tx);
        let mut offer: serde_json::Value = serde_json::from_str(&json("device.connect")).unwrap();
        offer["requires_local_confirmation"] = json!(true);
        offer["credential_kind"] = json!("invitation");
        assert!(agent.handle_signal_json(1, &offer.to_string()).is_none());
        assert!(agent.status().unwrap().pending_direct_session.is_some());
        agent
            .set_connection_methods(crate::connection_auth::ConnectionMethods {
                invitation: false,
                ..Default::default()
            })
            .unwrap();
        assert!(agent.status().unwrap().pending_direct_session.is_none());
        assert!(rx.recv().await.unwrap().contains("direct_offer_reject"));
        assert!(agent
            .handle_signal_json(1, &offer.to_string())
            .unwrap()
            .contains("direct_offer_reject"));
        offer["credential_kind"] = json!("security_code");
        assert!(agent.handle_signal_json(1, &offer.to_string()).is_none());
        agent
            .decide_device_connection(
                "11111111-1111-1111-1111-111111111111",
                ConnectionPermissions::default(),
                false,
            )
            .unwrap();
        assert!(agent.status().unwrap().active_direct_session.is_some());
        agent
            .set_connection_methods(crate::connection_auth::ConnectionMethods {
                security_code: false,
                invitation: false,
                ..Default::default()
            })
            .unwrap();
        assert!(agent.status().unwrap().active_direct_session.is_none());
        // An old server must not bypass a restricted device policy by omitting kind.
        offer.as_object_mut().unwrap().remove("credential_kind");
        assert!(agent
            .handle_signal_json(1, &offer.to_string())
            .unwrap()
            .contains("direct_offer_reject"));
    }
    #[tokio::test]
    async fn resident_ssh_requires_fresh_verified_security_code_and_revokes_on_disable() {
        let agent = DirectOfferAgent::default();
        activate_signal_generation(&agent, 1);
        let mut offer: serde_json::Value = serde_json::from_str(&json("device.connect")).unwrap();
        offer["requires_local_confirmation"] = json!(true);
        offer["requester_account_id"] = json!("account-A");
        offer["requested_tool"] = json!("terminal");
        offer["credential_kind"] = json!("security_code");
        assert!(agent.handle_signal_json(1, &offer.to_string()).is_none());
        let policy = crate::domain::ResidentSshPolicy {
            service: "https://example.test".into(),
            device: "dev".into(),
            owner: "approved-owner".into(),
        };
        agent.set_ssh_resident_policy(Some(policy.clone())).unwrap();
        agent.inner.lock().unwrap().signal_identity = Some(policy.clone());
        agent.inner.lock().unwrap().account_epoch = Some(Arc::new(AtomicBool::new(true)));
        assert!(agent.handle_signal_json(1, &offer.to_string()).is_none());
        offer["owner_account_id"] = json!("new-owner");
        assert!(agent.handle_signal_json(1, &offer.to_string()).is_none());
        offer["owner_account_id"] = json!("approved-owner");
        agent
            .inner
            .lock()
            .unwrap()
            .signal_identity
            .as_mut()
            .unwrap()
            .service = "https://other.test".into();
        assert!(agent.handle_signal_json(1, &offer.to_string()).is_none());
        agent.inner.lock().unwrap().signal_identity = Some(policy);
        for kind in ["invitation", "password", "one_time_code"] {
            offer["credential_kind"] = json!(kind);
            assert!(agent.handle_signal_json(1, &offer.to_string()).is_none());
            assert!(agent.status().unwrap().active_direct_session.is_none());
        }
        offer["credential_kind"] = json!("security_code");
        offer["requested_tool"] = json!("files");
        assert!(agent.handle_signal_json(1, &offer.to_string()).is_none());
        offer["requested_tool"] = json!("terminal");
        assert!(agent
            .handle_signal_json(1, &offer.to_string())
            .unwrap()
            .contains("direct_offer_ack"));
        assert_eq!(
            agent
                .inner
                .lock()
                .unwrap()
                .latest_active()
                .unwrap()
                .permissions,
            Some(ConnectionPermissions {
                ssh: true,
                ..Default::default()
            })
        );
        agent.set_ssh_resident_policy(None).unwrap();
        assert!(agent.status().unwrap().active_direct_session.is_none());
    }
    #[tokio::test]
    async fn primary_invitation_approval_only_installs_matching_pending_tool() {
        for eligible in [false, true] {
            let agent = DirectOfferAgent::default();
            activate_signal_generation(&agent, 1);
            let mut offer: serde_json::Value = serde_json::from_str(&json("device.connect")).unwrap();
            offer["requires_local_confirmation"] = json!(true);
            offer["credential_kind"] = json!("invitation");
            offer["primary_can_approve"] = json!(eligible);
            offer["requested_tool"] = json!("files");
            let approval = json!({
                "type":"primary_invitation_approved",
                "direct_session_id":offer["direct_session_id"],
                "requested_tool":"desktop"
            }).to_string();
            assert!(agent.handle_signal_json(1, &offer.to_string()).is_none());
            assert!(agent.handle_signal_json(2, &approval).is_none());
            let reply = agent.handle_signal_json(1, &approval);
            assert_eq!(reply.is_some(), eligible);
            assert_eq!(agent.status().unwrap().pending_direct_session.is_some(), !eligible);
            if eligible {
                assert!(reply.unwrap().contains("direct_offer_ack"));
                let inner = agent.inner.lock().unwrap();
                let permissions = inner.latest_active().unwrap().permissions.unwrap();
                assert!(permissions.files && !permissions.desktop);
            }
            assert!(agent.handle_signal_json(1, &approval).is_none());
        }
    }

    #[tokio::test]
    async fn target_can_sign_ongoing_consent_only_for_a_verified_exact_tool() {
        for eligible in [false, true] {
            let agent = DirectOfferAgent::default();
            activate_signal_generation(&agent, 1);
            let (tx, mut rx) = mpsc::channel(SIGNAL_QUEUE_CAPACITY);
            agent.inner.lock().unwrap().signal_tx = Some(tx);
            let mut offer: serde_json::Value = serde_json::from_str(&json("device.connect")).unwrap();
            offer["requires_local_confirmation"] = json!(true);
            offer["credential_kind"] = json!("invitation");
            offer["requested_tool"] = json!("desktop");
            offer["same_account"] = json!(false);
            offer["requester_account_id"] = serde_json::Value::Null;
            offer["owner_account_id"] = serde_json::Value::Null;
            offer["manual_requester_account_id"] = json!("owner");
            if eligible {
                offer["remember_device_id"] = json!("source");
                offer["remember_device_name"] = json!("MacAir");
            }
            assert!(agent.handle_signal_json(1, &offer.to_string()).is_none());
            let status = agent.status().unwrap();
            assert_eq!(status.pending_remember_device_id.is_some(), eligible);
            let session = status.pending_direct_session.as_deref().unwrap();
            let permissions = owner_tool_permissions(Some("desktop")).unwrap();
            assert!(agent.decide_device_connection(session, ConnectionPermissions {
                audio: false, ..permissions
            }, true).is_err());
            assert!(rx.try_recv().is_err());
            if !eligible {
                assert!(agent.decide_device_connection(session, permissions, true).is_err());
                assert!(rx.try_recv().is_err());
                continue;
            }
            agent.decide_device_connection(session, permissions, true).unwrap();
            let ack: serde_json::Value = serde_json::from_str(&rx.recv().await.unwrap()).unwrap();
            let proof = Some("test-install-proof-for-consent-receipt");
            assert_eq!(ack["type"], "direct_offer_ack_always");
            assert_eq!(ack["consent_receipt"], consent_receipt(proof, session, "allow_always").unwrap());
            assert_ne!(ack["consent_receipt"], consent_receipt(proof, session, "allow").unwrap());
            assert!(agent.decide_device_connection(session, permissions, true).is_err());
        }
    }

    #[tokio::test]
    async fn explicit_invitation_displays_its_requester_but_waits_for_target_to_accept() {
        let agent = DirectOfferAgent::default();
        activate_signal_generation(&agent, 1);
        let (tx, mut rx) = mpsc::channel(SIGNAL_QUEUE_CAPACITY);
        agent.inner.lock().unwrap().signal_tx = Some(tx);
        let mut offer: serde_json::Value = serde_json::from_str(&json("device.connect")).unwrap();
        let accept_by = Utc::now() + chrono::Duration::seconds(30);
        offer["requires_local_confirmation"] = json!(true);
        offer["credential_kind"] = json!("invitation");
        offer["requested_tool"] = json!("files");
        offer["same_account"] = json!(false);
        offer["requester_account_id"] = serde_json::Value::Null;
        offer["owner_account_id"] = serde_json::Value::Null;
        offer["manual_requester_account_id"] = json!("owner");
        offer["accept_by"] = json!(accept_by);
        assert!(agent.handle_signal_json(1, &offer.to_string()).is_none());
        let status = agent.status().unwrap();
        assert_eq!(status.pending_requester.as_deref(), Some("owner"));
        assert!(status.pending_one_time_invitation);
        assert_eq!(status.pending_expires_at, Some(accept_by));
        assert!(status.active_direct_session.is_none());
        assert!(rx.try_recv().is_err());
        agent.decide_device_connection(
            status.pending_direct_session.as_deref().unwrap(),
            ConnectionPermissions { files: true, ..Default::default() },
            false,
        ).unwrap();
        assert!(rx.recv().await.unwrap().contains("direct_offer_ack"));
        assert!(agent.status().unwrap().active_direct_session.is_some());
    }

    #[tokio::test]
    async fn same_account_requires_server_attestation_and_recognized_scope() {
        let agent = DirectOfferAgent::default();
        activate_signal_generation(&agent, 1);
        let mut offer: serde_json::Value = serde_json::from_str(&json("device.connect")).unwrap();
        offer["requires_local_confirmation"] = json!(true);
        offer["requester_account_id"] = json!("owner");
        offer["credential_kind"] = json!("invitation");
        offer["requested_tool"] = json!("files");
        assert!(agent.handle_signal_json(1, &offer.to_string()).is_none());
        offer["same_account"] = json!(true);
        assert!(agent.handle_signal_json(1, &offer.to_string()).is_none());
        offer["owner_account_id"] = json!("owner");
        offer["requested_tool"] = json!("unrecognized");
        assert!(agent.handle_signal_json(1, &offer.to_string()).is_none());
        offer["requested_tool"] = json!("files");
        agent
            .set_connection_methods(crate::connection_auth::ConnectionMethods {
                invitation: false,
                ..Default::default()
            })
            .unwrap();
        assert!(agent
            .handle_signal_json(1, &offer.to_string())
            .unwrap()
            .contains("direct_offer_reject"));
        agent.set_connection_methods(Default::default()).unwrap();
        assert!(agent
            .handle_signal_json(1, &offer.to_string())
            .unwrap()
            .contains("direct_offer_ack"));
        assert_eq!(
            agent
                .inner
                .lock()
                .unwrap()
                .latest_active()
                .unwrap()
                .permissions,
            Some(ConnectionPermissions {
                files: true,
                ..Default::default()
            })
        );
    }
    #[tokio::test]
    async fn invalidated_epoch_denies_final_ack_and_binding_before_watchdog_tick() {
        let agent = DirectOfferAgent::default();
        activate_signal_generation(&agent, 1);
        let epoch = Arc::new(AtomicBool::new(true));
        agent.inner.lock().unwrap().account_epoch = Some(epoch.clone());
        let offer = parse_offer(&json("ssh.terminal")).unwrap();
        let id = offer.direct_session_id.clone();
        agent.install_bound(offer, Some(1)).unwrap();
        let binding = agent
            .inner
            .lock()
            .unwrap()
            .latest_active()
            .unwrap()
            .binding
            .clone();
        epoch.store(false, Ordering::Release);
        assert!(!agent.active_direct_session_matches(1, &id));
        assert!(agent.active_capability(&binding).is_none());
    }
    #[test]
    fn desktop_sound_is_scoped_to_new_owner_desktops() {
        let mut offer = parse_offer(&json("device.connect")).unwrap();
        offer.same_account = true;
        offer.requires_local_confirmation = true;
        offer.requester_account_id = Some("owner".into());
        offer.owner_account_id = offer.requester_account_id.clone();
        offer.credential_kind = Some("security_code".into());
        offer.requested_tool = Some("desktop".into());
        let grant = |offer: &WireOffer| auto_permissions(offer, ResidentAllowances::default());
        let desktop = grant(&offer).unwrap().unwrap();
        assert!(desktop.audio && desktop.desktop);
        assert!(!desktop.voice && !desktop.microphone && !desktop.camera);
        // An invitation approved elsewhere keeps its original scope.
        assert!(!permissions_for_requested_tool(Some("desktop")).unwrap().audio);
        for tool in ["view", "terminal", "files", "camera"] {
            offer.requested_tool = Some(tool.into());
            assert!(!grant(&offer).unwrap().unwrap().audio);
        }
        offer.requested_tool = Some("desktop".into());
        offer.requester_account_id = Some("other".into());
        assert!(grant(&offer).is_none());
    }

    #[test]
    fn paused_signal_cannot_finish_an_inflight_automatic_admission() {
        let agent = DirectOfferAgent::default();
        activate_signal_generation(&agent, 1);
        let mut offer = parse_offer(&json("device.connect")).unwrap();
        offer.same_account = true;
        offer.requires_local_confirmation = true;
        offer.requester_account_id = Some("owner".into());
        offer.owner_account_id = offer.requester_account_id.clone();
        offer.credential_kind = Some("invitation".into());
        offer.requested_tool = Some("terminal".into());
        let permissions = auto_permissions(&offer, ResidentAllowances::default()).unwrap();
        agent.stop().unwrap();
        let _ = agent.install_offer(offer, Some(1), permissions, true);
        assert!(agent.status().unwrap().active_direct_session.is_none());
    }
    #[test]
    fn legacy_grant_confirmation_is_not_waived_for_device_owner() {
        for capability in [
            "ssh.terminal",
            "usb.control",
            "port.forward",
            "desktop.control",
        ] {
            let mut offer = parse_offer(&json(capability)).unwrap();
            offer.requires_local_confirmation = true;
            offer.requester_account_id = Some("owner".into());
            offer.same_account = true;
            assert_eq!(
                auto_permissions(
                    &offer,
                    ResidentAllowances {
                        ssh: true,
                        forward: true,
                        usb: true,
                    }
                ),
                None
            );
        }
    }
    #[test]
    fn readiness_requires_authenticated_server_signal_and_clears_on_stop() {
        let agent = DirectOfferAgent::default();
        {
            let mut inner = agent.inner.lock().unwrap();
            inner.running = true;
            inner.signal_generation = 1;
        }
        assert!(!agent.status().unwrap().ready);
        assert!(matches!(
            agent.require_ready(),
            Err(DirectOfferError::NotReady)
        ));
        agent.handle_signal_json(1, r#"{"type":"authenticated","role":"device"}"#);
        assert!(agent.status().unwrap().ready);
        agent.stop().unwrap();
        assert!(!agent.status().unwrap().ready);
    }
    #[tokio::test]
    async fn direct_offer_ack_follows_only_an_exact_active_install() {
        let agent = DirectOfferAgent::default();
        activate_signal_generation(&agent, 1);
        let acknowledgement = agent.handle_signal_json(1, &json("ssh.terminal"));
        let receipt = consent_receipt(
            Some("test-install-proof-for-consent-receipt"),
            "11111111-1111-1111-1111-111111111111",
            "allow",
        )
        .unwrap();
        assert_eq!(
            acknowledgement,
            Some(
                serde_json::json!({
                    "type": "direct_offer_ack",
                    "direct_session_id": "11111111-1111-1111-1111-111111111111",
                    "consent_receipt": receipt,
                })
                .to_string()
            )
        );
        assert!(agent
            .registry
            .authorize(&terminal_binding(), CtunStreamKind::Terminal)
            .is_ok());
        let rejection = agent.handle_signal_json(2, &json("ssh.terminal"));
        assert_eq!(
            rejection,
            Some(
                serde_json::json!({
                    "type": "direct_offer_reject",
                    "direct_session_id": "11111111-1111-1111-1111-111111111111",
                    "consent_receipt": consent_receipt(
                        Some("test-install-proof-for-consent-receipt"),
                        "11111111-1111-1111-1111-111111111111",
                        "reject",
                    )
                    .unwrap(),
                })
                .to_string()
            )
        );
        assert!(agent
            .handle_signal_json(1, "{\"type\":\"direct_offer\"}")
            .is_none());
    }

    #[test]
    fn unacknowledged_signal_times_out_only_for_current_generation() {
        let agent = DirectOfferAgent::default();
        activate_signal_generation(&agent, 2);
        let (stop, receiver) = watch::channel(false);
        {
            let mut inner = agent.inner.lock().unwrap();
            inner.last_signal_at = None;
            inner.signal_ready = false;
            inner.stop = Some(stop);
        }
        assert!(!agent.revoke_if_signal_stale(1, SIGNAL_START_TIMEOUT));
        assert!(agent.revoke_if_signal_stale(2, Duration::from_secs(24)));
        assert!(!*receiver.borrow());
        assert!(!agent.revoke_if_signal_stale(2, SIGNAL_START_TIMEOUT));
        assert!(*receiver.borrow());
    }

    #[test]
    fn stale_signal_requests_socket_shutdown_for_reconnect() {
        let agent = DirectOfferAgent::default();
        activate_signal_generation(&agent, 1);
        let (stop, receiver) = watch::channel(false);
        {
            let mut inner = agent.inner.lock().unwrap();
            inner.stop = Some(stop);
        }
        assert!(agent.revoke_if_signal_stale(1, Duration::ZERO));
        assert!(!*receiver.borrow());
        {
            let mut inner = agent.inner.lock().unwrap();
            inner.last_signal_at = Some(Instant::now() - Duration::from_secs(31));
        }
        assert!(!agent.revoke_if_signal_stale(1, Duration::ZERO));
        assert!(*receiver.borrow());
        agent.signal_connection_ended(1);
        assert!(!agent.status().unwrap().running);
    }

    #[test]
    fn readiness_clears_when_the_authenticated_signal_becomes_stale() {
        let agent = DirectOfferAgent::default();
        activate_signal_generation(&agent, 1);
        {
            let mut inner = agent.inner.lock().unwrap();
            inner.last_signal_at = Some(Instant::now() - Duration::from_secs(31));
        }
        assert!(!agent.status().unwrap().ready);
        assert!(matches!(
            agent.require_ready(),
            Err(DirectOfferError::NotReady)
        ));
    }
    fn terminal_binding() -> GrantBinding {
        GrantBinding {
            session_grant_id: "direct:11111111-1111-1111-1111-111111111111".into(),
            access_grant_id: "22222222-2222-2222-2222-222222222222".into(),
            nonce: "0123456789abcdef".into(),
        }
    }
    #[tokio::test]
    async fn signaling_disconnect_revokes_the_active_direct_binding() {
        let agent = DirectOfferAgent::default();
        activate_signal_generation(&agent, 1);
        agent.install_json(&json("ssh.terminal")).unwrap();
        let binding = terminal_binding();
        assert!(agent
            .registry
            .authorize(&binding, CtunStreamKind::Terminal)
            .is_ok());
        agent.signal_connection_ended(1);
        assert!(!agent.status().unwrap().ready);
        assert!(agent
            .registry
            .authorize(&binding, CtunStreamKind::Terminal)
            .is_err());
    }
    #[tokio::test]
    async fn old_signal_task_cannot_disable_a_replacement_session() {
        let agent = DirectOfferAgent::default();
        activate_signal_generation(&agent, 1);
        agent.install_json(&json("ssh.terminal")).unwrap();
        agent.stop().unwrap();
        activate_signal_generation(&agent, 2);
        // A buffered offer from the stopped WSS task cannot mutate the
        // replacement generation after the generation check.
        agent.handle_signal_json(1, &json("ssh.terminal"));
        assert!(agent.status().unwrap().active_direct_session.is_none());
        agent.handle_signal_json(2, &json("ssh.terminal"));
        let binding = terminal_binding();
        agent.signal_connection_ended(1);
        assert!(agent
            .registry
            .authorize(&binding, CtunStreamKind::Terminal)
            .is_ok());
        agent.signal_connection_ended(2);
        assert!(agent
            .registry
            .authorize(&binding, CtunStreamKind::Terminal)
            .is_err());
    }

    #[test]
    fn native_rendezvous_request_uses_the_canonical_origin() {
        let request = native_rendezvous_request("wss://aixnn.com/v1/rendezvous/ws").unwrap();
        assert_eq!(request.headers().get(ORIGIN).unwrap(), "https://aixnn.com");
    }

    #[tokio::test(start_paused = true)]
    async fn native_rendezvous_falls_back_to_ipv4_while_first_ipv6_is_pending() {
        let first_v6 = "[2001:db8::1]:443".parse::<SocketAddr>().unwrap();
        let second_v6 = "[2001:db8::2]:443".parse().unwrap();
        let v4 = "192.0.2.1:443".parse().unwrap();
        let (pending_attempt, mut dropped) = tokio::sync::oneshot::channel::<()>();
        let mut pending_attempt = Some(pending_attempt);
        let mut attempts = Vec::new();
        let started = tokio::time::Instant::now();
        let winner = tokio::time::timeout(
            RENDEZVOUS_CONNECT_STAGGER * 2,
            race_rendezvous(&[first_v6, second_v6, v4], |addr| {
                attempts.push(addr);
                let guard = if addr == first_v6 {
                    pending_attempt.take()
                } else {
                    None
                };
                async move {
                    if let Some(_guard) = guard {
                        std::future::pending().await
                    } else {
                        Ok(addr)
                    }
                }
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner, v4);
        assert_eq!(attempts, [first_v6, v4]);
        assert!(started.elapsed() >= RENDEZVOUS_CONNECT_STAGGER);
        assert_eq!(
            dropped.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn native_rendezvous_keeps_working_ipv6_when_preferred() {
        let v6 = "[2001:db8::1]:443".parse::<SocketAddr>().unwrap();
        let v4 = "192.0.2.1:443".parse().unwrap();
        let mut attempts = Vec::new();
        let winner = race_rendezvous(&[v6, v4], |addr| {
            attempts.push(addr);
            std::future::ready(Ok(addr))
        })
        .await
        .unwrap();
        assert_eq!(winner, v6);
        assert_eq!(attempts, [v6]);
    }

    #[tokio::test(start_paused = true)]
    async fn native_rendezvous_immediate_errors_do_not_wait_for_stagger() {
        let v6 = "[2001:db8::1]:443".parse::<SocketAddr>().unwrap();
        let v4 = "192.0.2.1:443".parse().unwrap();
        let mut attempts = Vec::new();
        let started = tokio::time::Instant::now();
        let error = race_rendezvous(&[v6, v4], |addr| {
            attempts.push(addr);
            let kind = if addr == v6 {
                io::ErrorKind::AddrNotAvailable
            } else {
                io::ErrorKind::ConnectionRefused
            };
            std::future::ready(Err::<(), _>(Box::new(WsError::Io(kind.into()))))
        })
        .await
        .unwrap_err();
        assert!(
            matches!(*error, WsError::Io(error) if error.kind() == io::ErrorKind::ConnectionRefused)
        );
        assert_eq!(attempts, [v6, v4]);
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[tokio::test]
    #[allow(clippy::result_large_err)] // Tungstenite specifies the server callback's error type.
    async fn native_rendezvous_upgrade_retains_path_host_and_origin() {
        use tokio_tungstenite::{
            accept_hdr_async,
            tungstenite::{handshake::server::Response, http::header::HOST},
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authority = format!("localhost:{}", listener.local_addr().unwrap().port());
        let url = format!("ws://{authority}/v1/rendezvous/ws?test=1");
        let server = async {
            let (stream, _) = listener.accept().await.unwrap();
            accept_hdr_async(stream, |request: &Request<()>, response: Response| {
                assert_eq!(
                    request.uri().path_and_query().unwrap(),
                    "/v1/rendezvous/ws?test=1"
                );
                assert_eq!(request.headers()[HOST].to_str().unwrap(), authority);
                assert_eq!(request.headers()[ORIGIN], "https://aixnn.com");
                Ok(response)
            })
            .await
            .unwrap()
        };
        let (client, _) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(connect_native_rendezvous(&url), server)
        })
        .await
        .unwrap();
        assert_eq!(client.unwrap().1.status().as_u16(), 101);
    }

    #[test]
    fn rejects_expired_or_unavailable_offer() {
        for capability in ["untrusted.capability", "usb.view", "debug.execute"] {
            assert!(parse_offer(&json(capability)).is_err());
        }
        for capability in ["screen.share", "desktop.control", "usb.control"] {
            assert!(parse_offer(&json(capability)).is_ok());
        }
        let expired = serde_json::json!({"type":"direct_offer","direct_session_id":"11111111-1111-1111-1111-111111111111","access_grant_id":"22222222-2222-2222-2222-222222222222","capability":"ssh.terminal","nonce":"0123456789abcdef","expires_at":"2020-01-01T00:00:00Z"}).to_string();
        assert!(parse_offer(&expired).is_err());
    }

    #[test]
    fn usb_grants_stay_scoped_and_device_connections_require_explicit_usb_permission() {
        assert_eq!(
            scope("usb.control"),
            Some(&[CtunStreamKind::Control, CtunStreamKind::Usb][..])
        );
        assert!(scope("device.connect")
            .unwrap()
            .contains(&CtunStreamKind::Usb));
        assert!(!ConnectionPermissions::default().allows(CtunStreamKind::Usb));
        assert!(ConnectionPermissions {
            usb: true,
            ..Default::default()
        }
        .allows(CtunStreamKind::Usb));
    }

    #[test]
    fn browser_endpoint_status_omits_connection_details() {
        let native_status = LocalEndpointStatus {
            running: true,
            state: "listening",
            candidate_count: 2,
            candidate: Some("192.168.1.25:4433".into()),
            certificate_fingerprint: Some("sensitive-certificate-fingerprint".into()),
            expires_at: Some(Utc::now()),
            reachability: "local-LAN only; native STUN not configured",
        };
        assert_eq!(
            native_status.candidate.as_deref(),
            Some("192.168.1.25:4433")
        );
        assert_eq!(
            native_status.certificate_fingerprint.as_deref(),
            Some("sensitive-certificate-fingerprint")
        );

        let serialized =
            serde_json::to_value(BrowserLocalEndpointStatus::from(native_status)).unwrap();
        let object = serialized.as_object().unwrap();
        assert!(!object.contains_key("candidate"));
        assert!(!object.contains_key("certificate_fingerprint"));
        assert!(!serialized.to_string().contains("192.168.1.25:4433"));
        assert!(!serialized
            .to_string()
            .contains("sensitive-certificate-fingerprint"));
    }

    #[tokio::test]
    async fn active_binding_can_be_revoked_without_stopping_signaling() {
        let agent = DirectOfferAgent::default();
        activate_signal_generation(&agent, 1);
        agent.install_json(&json("ssh.terminal")).unwrap();
        let binding = terminal_binding();
        agent.revoke_current_binding().unwrap();
        assert!(agent
            .registry
            .authorize(&binding, CtunStreamKind::Terminal)
            .is_err());
        assert!(agent.inner.lock().unwrap().running);
    }

    #[tokio::test]
    async fn stopped_endpoint_status_hides_transport_details() {
        let service = LocalEndpointService::start(
            DirectOfferAgent::default(),
            Arc::new(SshManager::default()),
            "dev".into(),
            vec![],
        )
        .unwrap();
        service.stop();
        let status = service.status();
        assert!(!status.running);
        assert!(status.candidate.is_none());
        assert!(status.certificate_fingerprint.is_none());
        assert!(status.expires_at.is_none());
    }

    #[tokio::test]
    async fn endpoint_routes_a_real_exact_terminal_frame_to_fixed_local_executor() {
        let agent = DirectOfferAgent::default();
        agent.install_json(&json("ssh.terminal")).unwrap();
        let service = LocalEndpointService::start(
            agent.clone(),
            Arc::new(SshManager::default()),
            "dev".into(),
            vec![],
        )
        .unwrap();
        let binding = GrantBinding {
            session_grant_id: "direct:11111111-1111-1111-1111-111111111111".into(),
            access_grant_id: "22222222-2222-2222-2222-222222222222".into(),
            nonce: "0123456789abcdef".into(),
        };
        let certificate = rustls::pki_types::CertificateDer::from(
            URL_SAFE_NO_PAD
                .decode(service.certificate_der_b64())
                .unwrap(),
        );
        let client_registry = Arc::new(GrantRegistry::default());
        client_registry.allow_scoped(binding.clone(), &[CtunStreamKind::Terminal]);
        let client = pinned_client(certificate).unwrap();
        let connection = connect_pinned(
            &client,
            service.candidate().parse().unwrap(),
            client_registry,
        )
        .await
        .unwrap();
        // This requested target is intentionally ignored by the endpoint.
        // Receipt of a typed response proves the first frame was routed to
        // the fixed local executor rather than discarded at accept time.
        let response = request(
            &connection,
            binding.clone(),
            RemoteSshRequest::Terminal {
                request_id: "service_1".into(),
                target: SshTarget {
                    host: "198.51.100.9".into(),
                    user: "untrusted".into(),
                    port: 2222,
                },
                action: TerminalAction::CurrentIdentity,
                timeout_ms: 500,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            response,
            RemoteSshResponse::Terminal {
                value: crate::ssh_session::SshCommandResult {
                    status: OperationStatus::Completed
                        | OperationStatus::Failed
                        | OperationStatus::Unavailable
                        | OperationStatus::TimedOut,
                    ..
                },
                ..
            }
        ));
        let second_response = request(
            &connection,
            binding.clone(),
            RemoteSshRequest::Terminal {
                request_id: "service_2".into(),
                target: SshTarget {
                    host: "198.51.100.10".into(),
                    user: "still-untrusted".into(),
                    port: 2223,
                },
                action: TerminalAction::CurrentIdentity,
                timeout_ms: 500,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            second_response,
            RemoteSshResponse::Terminal {
                value: crate::ssh_session::SshCommandResult {
                    status: OperationStatus::Completed
                        | OperationStatus::Failed
                        | OperationStatus::Unavailable
                        | OperationStatus::TimedOut,
                    ..
                },
                ..
            }
        ));
        connection
            .send(CtunFrame {
                kind: CtunStreamKind::Terminal,
                binding,
                payload: b"not-json".to_vec(),
            })
            .await
            .unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(2), connection.recv()).await;
        assert!(matches!(closed, Ok(Err(_))));
        connection.close();
        client.close(0_u32.into(), b"done");
        service.stop();
    }

    #[tokio::test]
    async fn endpoint_closes_after_a_malformed_desktop_input_frame() {
        let agent = DirectOfferAgent::default();
        agent.set_desktop_consent(true).unwrap();
        agent.install_json(&json("desktop.control")).unwrap();
        let service = LocalEndpointService::start(
            agent,
            Arc::new(SshManager::default()),
            "dev".into(),
            vec![],
        )
        .unwrap();
        let binding = terminal_binding();
        let certificate = rustls::pki_types::CertificateDer::from(
            URL_SAFE_NO_PAD
                .decode(service.certificate_der_b64())
                .unwrap(),
        );
        let client_registry = Arc::new(GrantRegistry::default());
        client_registry.allow_scoped(
            binding.clone(),
            &[CtunStreamKind::Control, CtunStreamKind::DesktopInput],
        );
        let client = pinned_client(certificate).unwrap();
        let connection = connect_pinned(
            &client,
            service.candidate().parse().unwrap(),
            client_registry,
        )
        .await
        .unwrap();
        connection
            .send(CtunFrame {
                kind: CtunStreamKind::Control,
                binding: binding.clone(),
                payload: Vec::new(),
            })
            .await
            .unwrap();
        let acknowledgement = connection.recv().await.unwrap();
        assert_eq!(acknowledgement.kind, CtunStreamKind::Control);
        assert_eq!(acknowledgement.binding, binding);
        assert!(acknowledgement.payload.is_empty());
        connection
            .send(CtunFrame {
                kind: CtunStreamKind::DesktopInput,
                binding: terminal_binding(),
                payload: b"not-a-typed-input-event".to_vec(),
            })
            .await
            .unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(2), connection.recv()).await;
        assert!(matches!(closed, Ok(Err(_))));
        connection.close();
        client.close(0_u32.into(), b"done");
        service.stop();
    }

    #[tokio::test]
    async fn direct_offer_routes_configured_label_to_bounded_echo_forwarder() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_address = echo_listener.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let (mut socket, _) = echo_listener.accept().await.unwrap();
            let mut bytes = [0u8; 16];
            let count = socket.read(&mut bytes).await.unwrap();
            socket.write_all(&bytes[..count]).await.unwrap();
        });
        let agent = DirectOfferAgent::default();
        agent.install_json(&json("port.forward")).unwrap();
        let service = LocalEndpointService::start(
            agent,
            Arc::new(SshManager::default()),
            "dev".into(),
            vec![PortForwardDestinationPolicy {
                label: "echo".into(),
                address: echo_address,
                enabled: true,
            }],
        )
        .unwrap();
        let binding = GrantBinding {
            session_grant_id: "direct:11111111-1111-1111-1111-111111111111".into(),
            access_grant_id: "22222222-2222-2222-2222-222222222222".into(),
            nonce: "0123456789abcdef".into(),
        };
        let cert = rustls::pki_types::CertificateDer::from(
            URL_SAFE_NO_PAD
                .decode(service.certificate_der_b64())
                .unwrap(),
        );
        let registry = Arc::new(GrantRegistry::default());
        registry.allow_scoped(binding.clone(), &[CtunStreamKind::TcpForward]);
        let client = pinned_client(cert).unwrap();
        let connection = connect_pinned(&client, service.candidate().parse().unwrap(), registry)
            .await
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let (_stop, cancel) = watch::channel(false);
        let task = tokio::spawn(port_forward::forward_one_local_client(
            connection,
            binding,
            listener,
            "echo".into(),
            cancel,
        ));
        let mut app = TcpStream::connect(local).await.unwrap();
        app.write_all(b"policy-ok").await.unwrap();
        let mut result = [0u8; 9];
        app.read_exact(&mut result).await.unwrap();
        assert_eq!(&result, b"policy-ok");
        drop(app);
        assert!(task.await.unwrap().is_ok());
        echo.await.unwrap();
        service.stop();
        client.close(0_u32.into(), b"done");
    }

    #[tokio::test]
    async fn confirmation_required_offer_waits_for_native_decision() {
        let agent = DirectOfferAgent::default();
        let (signal_tx, mut signal_rx) = mpsc::channel(SIGNAL_QUEUE_CAPACITY);
        {
            let mut inner = agent.inner.lock().unwrap();
            inner.running = true;
            inner.signal_ready = true;
            inner.last_signal_at = Some(Instant::now());
            inner.signal_generation = 7;
            inner.signal_tx = Some(signal_tx);
            inner.install_proof = Some("test-install-proof-for-consent-receipt".into());
        }
        let session_id = "11111111-1111-1111-1111-111111111111";
        let offer = json!({
            "type": "direct_offer",
            "direct_session_id": session_id,
            "access_grant_id": "22222222-2222-2222-2222-222222222222",
            "capability": "ssh.terminal",
            "nonce": "0123456789abcdef",
            "expires_at": (Utc::now() + chrono::Duration::minutes(1)).to_rfc3339(),
            "requires_local_confirmation": true
        })
        .to_string();

        assert!(agent.handle_signal_json(7, &offer).is_none());
        let pending = agent.status().unwrap();
        assert_eq!(pending.pending_direct_session.as_deref(), Some(session_id));
        assert!(pending.active_direct_session.is_none());

        agent.decide_pending_offer(session_id, true).unwrap();
        let active = agent.status().unwrap();
        assert_eq!(active.active_direct_session.as_deref(), Some(session_id));
        assert!(active.pending_direct_session.is_none());
        assert_eq!(
            signal_rx.try_recv().unwrap(),
            json!({
                "type":"direct_offer_ack",
                "direct_session_id":session_id,
                "consent_receipt": consent_receipt(
                    Some("test-install-proof-for-consent-receipt"),
                    session_id,
                    "allow",
                ).unwrap()
            })
            .to_string()
        );
    }

    #[test]
    fn mdns_ssh_token_auto_permissions_and_allowed_username() {
        let agent = DirectOfferAgent::default();
        let mut inner = agent.inner.lock().unwrap();
        inner.running = true;
        inner.signal_ready = true;
        inner.signal_generation = 9;
        inner.install_proof = Some("test-install-proof-for-consent-receipt".into());
        drop(inner);

        let session_id = "22222222-2222-2222-2222-222222222222";
        let access_grant_id = "33333333-3333-3333-3333-333333333333";
        let nonce = "0123456789abcdef";
        let offer_json = json!({
            "type": "direct_offer",
            "direct_session_id": session_id,
            "access_grant_id": access_grant_id,
            "capability": "ssh.terminal",
            "nonce": nonce,
            "expires_at": (Utc::now() + chrono::Duration::minutes(2)).to_rfc3339(),
            "requires_local_confirmation": true,
            "requester_account_id": format!("mdns_ssh_token:{access_grant_id}"),
            "owner_account_id": "account-owner",
            "same_account": false,
            "credential_kind": "mdns_ssh_token",
            "requested_tool": "terminal",
            "allowed_username": "ops_user"
        })
        .to_string();

        let ack = agent.handle_signal_json(9, &offer_json).unwrap();
        assert!(ack.contains("direct_offer_ack"));
        let binding = GrantBinding {
            session_grant_id: format!("direct:{session_id}"),
            access_grant_id: access_grant_id.into(),
            nonce: nonce.into(),
        };
        assert_eq!(
            agent.active_capability(&binding).as_deref(),
            Some("ssh.terminal")
        );
        assert_eq!(
            agent.allowed_ssh_username(&binding).as_deref(),
            Some("ops_user")
        );
    }

    #[tokio::test]
    async fn resident_forward_and_usb_require_security_code_and_revoke_independently() {
        let agent = DirectOfferAgent::default();
        activate_signal_generation(&agent, 1);
        let policy = crate::domain::ResidentSshPolicy {
            service: "https://example.test".into(),
            device: "dev".into(),
            owner: "approved-owner".into(),
        };
        agent
            .set_forward_resident_policy(Some(policy.clone()))
            .unwrap();
        agent.set_usb_resident_policy(Some(policy.clone())).unwrap();
        agent.inner.lock().unwrap().signal_identity = Some(policy);
        agent.inner.lock().unwrap().account_epoch = Some(Arc::new(AtomicBool::new(true)));

        // Non-forward/usb tools (e.g. files) must remain gated even with both enabled.
        let mut files_offer: serde_json::Value =
            serde_json::from_str(&json("device.connect")).unwrap();
        files_offer["direct_session_id"] = json!("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
        files_offer["requires_local_confirmation"] = json!(true);
        files_offer["requester_account_id"] = json!("account-A");
        files_offer["owner_account_id"] = json!("approved-owner");
        files_offer["credential_kind"] = json!("security_code");
        files_offer["requested_tool"] = json!("files");
        assert!(agent
            .handle_signal_json(1, &files_offer.to_string())
            .is_none());

        // Forward offer is admitted automatically with forward=true.
        let mut fwd_offer = files_offer.clone();
        fwd_offer["direct_session_id"] = json!("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb");
        fwd_offer["requested_tool"] = json!("forward");
        assert!(agent
            .handle_signal_json(1, &fwd_offer.to_string())
            .unwrap()
            .contains("direct_offer_ack"));

        // Presetting an approved USB busid mirrors a host that already configured USB sharing
        // on USB-capable platforms (Windows/Linux), allowing resident USB auto-admission.
        *agent.usb_policy.lock().unwrap() = crate::remote_usb::UsbPolicy {
            enabled: true,
            allowed_busids: vec!["1-1".into()],
        };

        // USB offer is admitted automatically with usb=true.
        let mut usb_offer = files_offer;
        usb_offer["direct_session_id"] = json!("cccccccc-cccc-cccc-cccc-cccccccccccc");
        usb_offer["requested_tool"] = json!("usb");
        assert!(agent
            .handle_signal_json(1, &usb_offer.to_string())
            .unwrap()
            .contains("direct_offer_ack"));

        assert_eq!(agent.status().unwrap().active_connections.len(), 2);

        // Disabling forward resident revokes only the forward session, keeping USB active.
        agent.set_forward_resident_policy(None).unwrap();
        let remaining = agent.status().unwrap().active_connections;
        assert_eq!(remaining.len(), 1);
        assert_eq!(
            remaining[0].session_id,
            "cccccccc-cccc-cccc-cccc-cccccccccccc"
        );

        // Disabling USB resident revokes the USB session.
        agent.set_usb_resident_policy(None).unwrap();
        assert!(agent.status().unwrap().active_connections.is_empty());
    }

    #[test]
    fn ai_share_permission_is_copy_backward_compatible_and_scoped() {
        // Legacy JSON without `ai_share` must deserialize cleanly with `ai_share = false`.
        let legacy: ConnectionPermissions = serde_json::from_value(json!({
            "desktop": false,
            "clipboard": false,
            "files": false,
            "ssh": false
        }))
        .unwrap();
        assert!(!legacy.ai_share);

        let ai_perms = permissions_for_requested_tool(Some("ai_share")).unwrap();
        assert!(ai_perms.ai_share);
        assert!(!ai_perms.forward);
        assert!(ai_perms.allows(CtunStreamKind::TcpForward));
        assert!(ai_perms
            .transport_streams(&[CtunStreamKind::Control, CtunStreamKind::TcpForward])
            .contains(&CtunStreamKind::TcpForward));

        // 验证旧版 JSON 缺少 aix_control 字段时默认关闭，且 control_mcp 请求精确仅授予 aix_control 权限
        assert!(!legacy.aix_control);
        let ctl_perms = permissions_for_requested_tool(Some("control_mcp")).unwrap();
        assert!(ctl_perms.aix_control);
        assert!(!ctl_perms.desktop && !ctl_perms.ssh && !ctl_perms.files && !ctl_perms.ai_share);
    }

    #[test]
    fn ready_signal_generation_tracks_authentication_disconnect_and_reconnect() {
        let agent = DirectOfferAgent::default();
        assert_eq!(agent.ready_signal_generation(), None);

        {
            let mut inner = agent.inner.lock().unwrap();
            inner.running = true;
            inner.signal_generation = 1;
            inner.signal_ready = false;
        }
        // 已启动但尚未收到 authenticated 响应前，代际号不可暴露。
        assert_eq!(agent.ready_signal_generation(), None);

        agent.refresh_signal_readiness(1);
        assert_eq!(agent.ready_signal_generation(), Some(1));

        agent.signal_connection_ended(1);
        assert_eq!(agent.ready_signal_generation(), None);

        {
            let mut inner = agent.inner.lock().unwrap();
            inner.running = true;
            inner.signal_generation = 2;
            inner.signal_ready = false;
        }
        agent.refresh_signal_readiness(2);
        assert_eq!(agent.ready_signal_generation(), Some(2));
    }

    #[tokio::test]
    async fn signal_state_change_notifies_on_readiness_and_disconnect() {
        let agent = DirectOfferAgent::default();
        {
            let mut inner = agent.inner.lock().unwrap();
            inner.running = true;
            inner.signal_generation = 1;
            inner.signal_ready = false;
        }

        // 在触发状态变化前注册唤醒，验证由 false->true 会立即通知等待方。
        let notifier = agent.signal_state_notifier();
        let ready_waiter = notifier.notified();
        tokio::pin!(ready_waiter);
        ready_waiter.as_mut().enable();
        agent.refresh_signal_readiness(1);
        tokio::time::timeout(Duration::from_secs(1), ready_waiter)
            .await
            .expect("refresh_signal_readiness false->true should wake waiter");

        // 断线结束当前代际时，等待方同样应立即收到通知。
        let disconnect_waiter = agent.wait_signal_state_change();
        tokio::pin!(disconnect_waiter);
        // A busy endpoint publisher must not consume the reconnect wakeup.
        let reconnect_waiter = notifier.notified();
        tokio::pin!(reconnect_waiter);
        reconnect_waiter.as_mut().enable();
        // 确认未变更前处于挂起状态。
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut disconnect_waiter)
                .await
                .is_err()
        );
        agent.signal_connection_ended(1);
        tokio::time::timeout(Duration::from_secs(1), reconnect_waiter)
            .await
            .expect("signal maintenance must wake before the publisher is polled");
        tokio::time::timeout(Duration::from_secs(1), disconnect_waiter)
            .await
            .expect("signal_connection_ended should wake waiter");
    }

    #[test]
    fn usb_offer_requires_local_confirmation_until_usb_policy_is_approved() {
        let mut offer = parse_offer(&json("device.connect")).unwrap();
        offer.same_account = true;
        offer.requires_local_confirmation = true;
        offer.requester_account_id = Some("owner".into());
        offer.owner_account_id = Some("owner".into());
        offer.credential_kind = Some("invitation".into());
        offer.requested_tool = Some("usb".into());

        // 支持 USB 共享的主机若尚未启用并批准任何设备，必须弹出本机确认窗口而非静默放行。
        assert_eq!(
            auto_permissions_with_usb_policy(&offer, ResidentAllowances::default(), true, false),
            None
        );

        // 本机已经批准至少一个 USB 设备后，同账号请求可自动搭配 usb 权限放行。
        let approved =
            auto_permissions_with_usb_policy(&offer, ResidentAllowances::default(), true, true)
                .expect("approved USB policy should restore same-account auto-admission")
                .expect("device.connect usb offer must map to explicit ConnectionPermissions");
        assert!(approved.usb);

        // 不支持 USB 共享的平台保持原有自动决策行为，避免破坏非共享主机的协议降级表现。
        assert!(
            auto_permissions_with_usb_policy(&offer, ResidentAllowances::default(), false, false)
                .is_some()
        );
    }

    #[test]
    fn apply_usb_policy_for_session_updates_without_revoking_target_session() {
        let agent = DirectOfferAgent::default();
        activate_signal_generation(&agent, 1);

        let mut primary = parse_offer(&json("device.connect")).unwrap();
        primary.requires_local_confirmation = true;
        primary.direct_session_id = "11111111-1111-1111-1111-111111111111".into();
        primary.access_grant_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".into();
        primary.nonce = "0123456789abcdef".into();
        let primary_perms = permissions_for_requested_tool(Some("usb")).unwrap();
        agent
            .install_offer(primary, Some(1), Some(primary_perms), false)
            .unwrap();

        let mut secondary = parse_offer(&json("usb.control")).unwrap();
        secondary.direct_session_id = "22222222-2222-2222-2222-222222222222".into();
        secondary.access_grant_id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb".into();
        secondary.nonce = "fedcba9876543210".into();
        agent.install_offer(secondary, Some(1), None, false).unwrap();

        let updated = crate::remote_usb::UsbPolicy {
            enabled: true,
            allowed_busids: vec!["3-8".into()],
        };
        agent
            .apply_usb_policy_for_session_checked(
                "11111111-1111-1111-1111-111111111111",
                updated,
                true,
            )
            .unwrap();

        let primary_binding = GrantBinding {
            session_grant_id: "direct:11111111-1111-1111-1111-111111111111".into(),
            access_grant_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".into(),
            nonce: "0123456789abcdef".into(),
        };
        let secondary_binding = GrantBinding {
            session_grant_id: "direct:22222222-2222-2222-2222-222222222222".into(),
            access_grant_id: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb".into(),
            nonce: "fedcba9876543210".into(),
        };
        // 目标会话保持激活且立即获得新批准的 busid，而其他 USB 会话被收敛撤销。
        let (policy, _) = agent
            .usb_authorization(&primary_binding)
            .expect("target session must stay active after in-session USB approval");
        assert_eq!(policy.allowed_busids, vec!["3-8"]);
        assert!(agent.usb_authorization(&secondary_binding).is_none());
    }
}

#[cfg(test)]
#[path = "media_router_tests.rs"]
mod media_router_tests;
